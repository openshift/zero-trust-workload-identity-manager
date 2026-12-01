package spiffe_csi_driver

import (
	"context"
	"errors"
	"fmt"
	"sync"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"k8s.io/client-go/tools/record"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/go-logr/logr"

	rbacv1 "k8s.io/api/rbac/v1"

	reconcilers "reconciler.io/runtime/reconcilers"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	customClient "github.com/openshift/zero-trust-workload-identity-manager/pkg/client"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/operand"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/status"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
)

const (
	DaemonSetAvailable                  = "DaemonSetAvailable"
	SecurityContextConstraintsAvailable = "SecurityContextConstraintsAvailable"
	ServiceAccountAvailable             = "ServiceAccountAvailable"
	CSIDriverAvailable                  = "CSIDriverAvailable"
)

// SpiffeCsiReconciler reconciles a SpiffeCsi object by composing
// reconciler.io/runtime sub-reconcilers: a ResourceReconciler fetches the CR,
// the ManageStatus advice records the outcome conditions, and each operand
// resource is reconciled from its desired state through an operand.Child:
//
//	ResourceReconciler fetches the CR and requeues on lookup errors
//	└─ Advice ManageStatus stashes the per-reconcile status manager and
//	   │                 applies collected conditions when the flow ends
//	   └─ Sequence
//	      ├─ SyncOwnerReference adopts the CR under the ZTWIM 'cluster' CR
//	      ├─ Validate           create-only mode and common spec validation
//	      ├─ ServiceAccount     ensures the spire-spiffe-csi-driver SA
//	      ├─ CSIDriver          ensures the CSIDriver object for the plugin
//	      ├─ PrivilegedRBAC     binds the privileged SCC for the driver pods
//	      └─ DaemonSet          ensures the spire-spiffe-csi-driver DaemonSet
//	                        and reflects its readiness on the status
//
// Validation failures are terminal (the spec must change to make progress):
// they record a Failed Ready condition and halt the sequence without
// requeueing. Transient errors are returned and requeued with backoff.
type SpiffeCsiReconciler struct {
	ctrlClient    customClient.CustomCtrlClient
	client        client.Client
	ctx           context.Context
	eventRecorder record.EventRecorder
	log           logr.Logger
	scheme        *runtime.Scheme

	composeOnce sync.Once
	composed    *reconcilers.ResourceReconciler[*v1alpha1.SpiffeCSIDriver]
}

// New returns a new Reconciler instance.
func New(mgr ctrl.Manager) (*SpiffeCsiReconciler, error) {
	c, err := customClient.NewCustomClient(mgr)
	if err != nil {
		return nil, err
	}
	return &SpiffeCsiReconciler{
		ctrlClient:    c,
		client:        c.GetClient(),
		ctx:           context.Background(),
		eventRecorder: mgr.GetEventRecorderFor(utils.ZeroTrustWorkloadIdentityManagerSpiffeCsiDriverControllerName),
		log:           ctrl.Log.WithName(utils.ZeroTrustWorkloadIdentityManagerSpiffeCsiDriverControllerName),
		scheme:        mgr.GetScheme(),
	}, nil
}

// Reconcile moves the current state of the cluster closer to the desired
// state. The work is delegated to the composed reconciler.io/runtime tree.
func (r *SpiffeCsiReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	r.composeOnce.Do(func() { r.composed = r.newResourceReconciler() })
	return r.composed.Reconcile(ctx, req)
}

// newResourceReconciler composes the reconciler.io/runtime tree for the
// SpiffeCSIDriver lifecycle. See the SpiffeCsiReconciler doc comment.
func (r *SpiffeCsiReconciler) newResourceReconciler() *reconcilers.ResourceReconciler[*v1alpha1.SpiffeCSIDriver] {
	return &reconcilers.ResourceReconciler[*v1alpha1.SpiffeCSIDriver]{
		Name:   "SpiffeCSIDriver",
		Type:   &v1alpha1.SpiffeCSIDriver{},
		Config: reconcilers.Config{Client: r.client, Recorder: r.eventRecorder},
		// status is persisted by the ManageStatus advice through the status
		// manager, keeping the conflict-aware status write path.
		SkipStatusUpdate: true,
		Reconciler: &reconcilers.Advice[*v1alpha1.SpiffeCSIDriver]{
			Name: "ManageStatus",
			Before: func(ctx context.Context, driver *v1alpha1.SpiffeCSIDriver) (context.Context, reconcile.Result, error) {
				return status.StashManager(operand.InitOutcomes(ctx), status.NewManager(r.ctrlClient), nil), reconcile.Result{}, nil
			},
			Reconciler: reconcilers.Sequence[*v1alpha1.SpiffeCSIDriver]{
				&reconcilers.SyncReconciler[*v1alpha1.SpiffeCSIDriver]{
					Name: "SyncOwnerReference",
					Sync: r.syncOwnerReference,
				},
				&reconcilers.SyncReconciler[*v1alpha1.SpiffeCSIDriver]{
					Name: "Validate",
					Sync: func(ctx context.Context, driver *v1alpha1.SpiffeCSIDriver) error {
						r.handleCreateOnlyMode(driver, status.RetrieveManager(ctx))
						if err := r.validateCommonConfig(driver, status.RetrieveManager(ctx)); err != nil {
							// spec validation failures are terminal, halt without requeueing
							return reconcilers.ErrHaltSubReconcilers
						}
						return nil
					},
				},
				operand.Child(&corev1.ServiceAccount{}, &corev1.ServiceAccountList{}, &operand.ChildSpec[*v1alpha1.SpiffeCSIDriver, *corev1.ServiceAccount]{
					Name:           "ServiceAccount",
					ConditionType:  ServiceAccountAvailable,
					SuccessMessage: "All ServiceAccount resources available",
					Desired: func(ctx context.Context, driver *v1alpha1.SpiffeCSIDriver) (*corev1.ServiceAccount, error) {
						return getSpiffeCSIDriverServiceAccount(driver.Spec.Labels), nil
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpiffeCSIDriver],
				}),
				operand.Child(&storagev1.CSIDriver{}, &storagev1.CSIDriverList{}, &operand.ChildSpec[*v1alpha1.SpiffeCSIDriver, *storagev1.CSIDriver]{
					Name:           "CSIDriver",
					ConditionType:  CSIDriverAvailable,
					SuccessMessage: "All CSIDriver resources available",
					Desired: func(ctx context.Context, driver *v1alpha1.SpiffeCSIDriver) (*storagev1.CSIDriver, error) {
						return getSpiffeCSIDriver(driver.Spec.PluginName, driver.Spec.Labels), nil
					},
					// Preserve fields set by Kubernetes before comparison
					Harmonize: harmonizeCSIDriver,
				}),
				operand.Child(&rbacv1.RoleBinding{}, &rbacv1.RoleBindingList{}, &operand.ChildSpec[*v1alpha1.SpiffeCSIDriver, *rbacv1.RoleBinding]{
					Name:           "PrivilegedRBAC",
					ConditionType:  SecurityContextConstraintsAvailable,
					Describe:       "privileged RoleBinding",
					SuccessMessage: "Privileged SCC RoleBinding reconciled",
					Desired: func(ctx context.Context, driver *v1alpha1.SpiffeCSIDriver) (*rbacv1.RoleBinding, error) {
						return getSpiffeCSIDriverPrivilegedRoleBinding(driver.Spec.Labels), nil
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpiffeCSIDriver],
				}),
				operand.Child(&appsv1.DaemonSet{}, &appsv1.DaemonSetList{}, &operand.ChildSpec[*v1alpha1.SpiffeCSIDriver, *appsv1.DaemonSet]{
					Name:          "DaemonSet",
					ConditionType: DaemonSetAvailable,
					Desired: func(ctx context.Context, driver *v1alpha1.SpiffeCSIDriver) (*appsv1.DaemonSet, error) {
						return generateSpiffeCsiDriverDaemonSet(driver.Spec), nil
					},
					// reflect the DaemonSet readiness on the status
					Reflect: func(ctx context.Context, driver *v1alpha1.SpiffeCSIDriver, ds *appsv1.DaemonSet, err error) {
						if ds != nil {
							status.RetrieveManager(ctx).CheckDaemonSetHealth(ctx, ds.Name, ds.Namespace, DaemonSetAvailable)
						}
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpiffeCSIDriver],
				}),
			},
			After: func(ctx context.Context, driver *v1alpha1.SpiffeCSIDriver, result reconcile.Result, err error) (reconcile.Result, error) {
				if applyErr := status.RetrieveManager(ctx).ApplyStatus(ctx, driver, status.RetrieveStatusAtGet(ctx), func() *v1alpha1.ConditionalStatus {
					return &driver.Status.ConditionalStatus
				}); applyErr != nil {
					r.log.Error(applyErr, "failed to update status")
				}
				return result, err
			},
		},
		// halted sequences (terminal validation failures) complete without requeueing
		AfterReconcile: func(ctx context.Context, req reconcile.Request, res reconcile.Result, err error) (reconcile.Result, error) {
			if errors.Is(err, reconcilers.ErrHaltSubReconcilers) {
				return res, nil
			}
			return res, err
		},
	}
}

// harmonizeCSIDriver copies the fields Kubernetes manages onto the desired
// CSIDriver before comparison and update.
func harmonizeCSIDriver(existing, desired *storagev1.CSIDriver) {
	desired.Spec.RequiresRepublish = existing.Spec.RequiresRepublish
	desired.Spec.SELinuxMount = existing.Spec.SELinuxMount
	desired.Spec.StorageCapacity = existing.Spec.StorageCapacity
	desired.Spec.TokenRequests = existing.Spec.TokenRequests

	// Preserve pointer fields if they exist in existing but we haven't set them
	if desired.Spec.AttachRequired == nil && existing.Spec.AttachRequired != nil {
		desired.Spec.AttachRequired = existing.Spec.AttachRequired
	}
	if desired.Spec.PodInfoOnMount == nil && existing.Spec.PodInfoOnMount != nil {
		desired.Spec.PodInfoOnMount = existing.Spec.PodInfoOnMount
	}
	if desired.Spec.FSGroupPolicy == nil && existing.Spec.FSGroupPolicy != nil {
		desired.Spec.FSGroupPolicy = existing.Spec.FSGroupPolicy
	}
}

// syncOwnerReference fetches the ZTWIM 'cluster' CR and adopts the
// SpiffeCSIDriver CR under it when the owner reference is missing. A missing
// ZTWIM CR is terminal for this reconcile cycle.
func (r *SpiffeCsiReconciler) syncOwnerReference(ctx context.Context, driver *v1alpha1.SpiffeCSIDriver) error {
	statusMgr := status.RetrieveManager(ctx)

	var ztwim v1alpha1.ZeroTrustWorkloadIdentityManager
	if err := r.ctrlClient.Get(ctx, types.NamespacedName{Name: "cluster"}, &ztwim); err != nil {
		if kerrors.IsNotFound(err) {
			r.log.Error(err, "failed to get ZeroTrustWorkloadIdentityManager")
			statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
				"Failed to retrieve ZeroTrustWorkloadIdentityManager from cluster",
				metav1.ConditionFalse)
			return reconcilers.ErrHaltSubReconcilers
		}
		return err
	}

	// Set ZTWIM as the owner of SpiffeCSIDriver only if needed
	if utils.NeedsOwnerReferenceUpdate(driver, &ztwim) {
		if err := controllerutil.SetControllerReference(&ztwim, driver, r.scheme); err != nil {
			r.log.Error(err, "failed to set controller reference on SpiffeCSIDriver")
			statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
				fmt.Sprintf("Failed to set owner reference on SpiffeCSIDriver: %v", err),
				metav1.ConditionFalse)
			return err
		}

		// Persist the owner reference to the cluster
		if err := r.ctrlClient.Update(ctx, driver); err != nil {
			r.log.Error(err, "failed to update SpiffeCSIDriver with owner reference")
			statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
				fmt.Sprintf("Failed to update SpiffeCSIDriver with owner reference: %v", err),
				metav1.ConditionFalse)
			return err
		}
	}

	return nil
}

// SetupWithManager sets up the controller with the Manager. The controller is
// wired with the controller-runtime builder directly (instead of the
// ResourceReconciler's own SetupWithManager) so the primary watch and the
// managed-resource watches keep their predicates and controller name. The
// operand children are covered by these watches; the sub-reconcilers
// register no watches of their own.
func (r *SpiffeCsiReconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.composeOnce.Do(func() { r.composed = r.newResourceReconciler() })
	rr := r.composed

	ctx := log.IntoContext(context.Background(), r.log)
	ctx = reconcilers.StashConfig(ctx, rr.Config)
	ctx = reconcilers.StashOriginalConfig(ctx, rr.Config)
	ctx = reconcilers.StashResourceType(ctx, rr.Type)
	ctx = reconcilers.StashOriginalResourceType(ctx, rr.Type)

	if err := rr.Validate(ctx); err != nil {
		return err
	}

	// Always enqueue the "cluster" CR for reconciliation
	mapFunc := func(ctx context.Context, _ client.Object) []reconcile.Request {
		return []reconcile.Request{
			{
				NamespacedName: types.NamespacedName{
					Name: "cluster",
				},
			},
		}
	}

	// Use component-specific predicate to only reconcile for csi component resources
	controllerManagedResourcePredicates := builder.WithPredicates(utils.ControllerManagedResourcesForComponent(utils.ComponentCSI))

	bldr := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.SpiffeCSIDriver{}, builder.WithPredicates(utils.GenerationOrOwnerReferenceChangedPredicate)).
		Named(utils.ZeroTrustWorkloadIdentityManagerSpiffeCsiDriverControllerName).
		Watches(&appsv1.DaemonSet{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.ServiceAccount{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&storagev1.CSIDriver{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&v1alpha1.ZeroTrustWorkloadIdentityManager{}, handler.EnqueueRequestsFromMapFunc(mapFunc), builder.WithPredicates(utils.ZTWIMSpecChangedPredicate))

	_, err := bldr.Build(rr)
	return err
}

// handleCreateOnlyMode checks and updates the create-only mode status
func (r *SpiffeCsiReconciler) handleCreateOnlyMode(driver *v1alpha1.SpiffeCSIDriver, statusMgr *status.Manager) bool {
	createOnlyMode := utils.IsInCreateOnlyMode()
	if createOnlyMode {
		r.log.Info("Running in create-only mode - will create resources if they don't exist but skip updates")
		statusMgr.AddCondition(utils.CreateOnlyModeStatusType, utils.CreateOnlyModeEnabled,
			"Create-Only Mode is active: Updates are not reconciled to existing resources",
			metav1.ConditionTrue)
	} else {
		existingCondition := apimeta.FindStatusCondition(driver.Status.ConditionalStatus.Conditions, utils.CreateOnlyModeStatusType)
		if existingCondition != nil && existingCondition.Status == metav1.ConditionTrue {
			statusMgr.AddCondition(utils.CreateOnlyModeStatusType, utils.CreateOnlyModeDisabled,
				"Create-only mode is disabled",
				metav1.ConditionFalse)
		}
	}
	return createOnlyMode
}

// validateCommonConfig validates common configuration fields (affinity, tolerations, nodeSelector, resources, labels)
func (r *SpiffeCsiReconciler) validateCommonConfig(driver *v1alpha1.SpiffeCSIDriver, statusMgr *status.Manager) error {
	return utils.ValidateAndUpdateStatus(
		r.log,
		statusMgr,
		utils.ResourceKindSpiffeCSIDriver,
		driver.Name,
		driver.Spec.Affinity,
		driver.Spec.Tolerations,
		driver.Spec.NodeSelector,
		driver.Spec.Resources,
		driver.Spec.Labels,
	)
}

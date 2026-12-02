package spire_agent

import (
	"context"
	"errors"
	"fmt"
	"sync"

	configv1 "github.com/openshift/api/config/v1"
	securityv1 "github.com/openshift/api/security/v1"
	customClient "github.com/openshift/zero-trust-workload-identity-manager/pkg/client"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"k8s.io/client-go/tools/record"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/go-logr/logr"

	reconcilers "reconciler.io/runtime/reconcilers"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/operand"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/status"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
)

const (
	DaemonSetAvailable                  = "DaemonSetAvailable"
	ConfigMapAvailable                  = "ConfigMapAvailable"
	SecurityContextConstraintsAvailable = "SecurityContextConstraintsAvailable"
	ServiceAccountAvailable             = "ServiceAccountAvailable"
	ServiceAvailable                    = "ServiceAvailable"
	RBACAvailable                       = "RBACAvailable"
	ConfigurationValid                  = "ConfigurationValid"
)

const spireAgentDaemonSetSpireAgentConfigHashAnnotationKey = "ztwim.openshift.io/spire-agent-config-hash"

// ztwimStasher passes the fetched parent CR between the sub-reconcilers of a
// single request.
var ztwimStasher = reconcilers.NewStasher[*v1alpha1.ZeroTrustWorkloadIdentityManager]("spire-agent/ztwim")

// SpireAgentReconciler reconciles a SpireAgent object by composing
// reconciler.io/runtime sub-reconcilers: a ResourceReconciler fetches the CR,
// the ManageStatus advice records the outcome conditions, and each operand
// resource is reconciled from its desired state through operand helpers:
//
//	ResourceReconciler fetches the CR and requeues on lookup errors
//	└─ Advice ManageStatus stashes the per-reconcile status manager and
//	   │                 applies collected conditions when the flow ends
//	   └─ Sequence
//	      ├─ SyncOwnerReference adopts the CR under the ZTWIM 'cluster' CR
//	      ├─ Validate           create-only mode and spec validation
//	      ├─ ServiceAccount     ensures the spire-agent SA
//	      ├─ Service            ensures the spire-agent Service
//	      ├─ RBAC               ensures the spire-agent ClusterRole(Binding)
//	      ├─ SCC                ensures the spire-agent SecurityContextConstraints
//	      ├─ ConfigMap          ensures the spire-agent ConfigMap
//	      ├─ DaemonSet          ensures the spire-agent DaemonSet (hash-annotated)
//	      │                     and reflects its readiness on the status
//	      └─ NetworkPolicies    ensures the spire-agent NetworkPolicies and
//	                          tracks the lastApplied status
//
// Validation failures are terminal (the spec must change to make progress):
// they record a Failed Ready condition and halt the sequence without
// requeueing. Transient errors are returned and requeued with backoff.
type SpireAgentReconciler struct {
	ctrlClient     customClient.CustomCtrlClient
	client         client.Client
	ctx            context.Context
	eventRecorder  record.EventRecorder
	log            logr.Logger
	scheme         *runtime.Scheme
	tlsProfileSpec *configv1.TLSProfileSpec

	composeOnce sync.Once
	composed    *reconcilers.ResourceReconciler[*v1alpha1.SpireAgent]
}

// New returns a new Reconciler instance.
func New(mgr ctrl.Manager, tlsProfileSpec *configv1.TLSProfileSpec) (*SpireAgentReconciler, error) {
	c, err := customClient.NewCustomClient(mgr)
	if err != nil {
		return nil, err
	}
	return &SpireAgentReconciler{
		ctrlClient:     c,
		client:         c.GetClient(),
		ctx:            context.Background(),
		eventRecorder:  mgr.GetEventRecorderFor(utils.ZeroTrustWorkloadIdentityManagerSpireAgentControllerName),
		log:            ctrl.Log.WithName(utils.ZeroTrustWorkloadIdentityManagerSpireAgentControllerName),
		scheme:         mgr.GetScheme(),
		tlsProfileSpec: tlsProfileSpec,
	}, nil
}

// Reconcile moves the current state of the cluster closer to the desired
// state. The work is delegated to the composed reconciler.io/runtime tree.
func (r *SpireAgentReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	r.composeOnce.Do(func() { r.composed = r.newResourceReconciler() })
	return r.composed.Reconcile(ctx, req)
}

// newResourceReconciler composes the reconciler.io/runtime tree for the
// SpireAgent lifecycle. See the SpireAgentReconciler doc comment.
func (r *SpireAgentReconciler) newResourceReconciler() *reconcilers.ResourceReconciler[*v1alpha1.SpireAgent] {
	return &reconcilers.ResourceReconciler[*v1alpha1.SpireAgent]{
		Name:   "SpireAgent",
		Type:   &v1alpha1.SpireAgent{},
		Config: reconcilers.Config{Client: r.client, Recorder: r.eventRecorder},
		// status is persisted by the ManageStatus advice through the status
		// manager, keeping the conflict-aware status write path.
		SkipStatusUpdate: true,
		Reconciler: &reconcilers.Advice[*v1alpha1.SpireAgent]{
			Name: "ManageStatus",
			Before: func(ctx context.Context, agent *v1alpha1.SpireAgent) (context.Context, reconcile.Result, error) {
				return status.StashManager(operand.InitOutcomes(ctx), status.NewManager(r.ctrlClient), agent.Status.DeepCopy()), reconcile.Result{}, nil
			},
			Reconciler: reconcilers.Sequence[*v1alpha1.SpireAgent]{
				&reconcilers.SyncReconciler[*v1alpha1.SpireAgent]{
					Name: "SyncOwnerReference",
					Sync: r.syncOwnerReference,
				},
				&reconcilers.SyncReconciler[*v1alpha1.SpireAgent]{
					Name: "Validate",
					Sync: func(ctx context.Context, agent *v1alpha1.SpireAgent) error {
						r.handleCreateOnlyMode(agent, status.RetrieveManager(ctx))
						if err := r.validateConfiguration(ctx, agent, status.RetrieveManager(ctx)); err != nil {
							// spec validation failures are terminal, halt without requeueing
							return reconcilers.ErrHaltSubReconcilers
						}
						return nil
					},
				},
				operand.Child(&corev1.ServiceAccount{}, &corev1.ServiceAccountList{}, &operand.ChildSpec[*v1alpha1.SpireAgent, *corev1.ServiceAccount]{
					Name:           "ServiceAccount",
					ConditionType:  ServiceAccountAvailable,
					SuccessMessage: "All ServiceAccount resources available",
					Desired: func(ctx context.Context, agent *v1alpha1.SpireAgent) (*corev1.ServiceAccount, error) {
						return getSpireAgentServiceAccount(agent.Spec.Labels), nil
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireAgent],
				}),
				operand.Child(&corev1.Service{}, &corev1.ServiceList{}, &operand.ChildSpec[*v1alpha1.SpireAgent, *corev1.Service]{
					Name:           "Service",
					ConditionType:  ServiceAvailable,
					SuccessMessage: "All Service resources available",
					Desired: func(ctx context.Context, agent *v1alpha1.SpireAgent) (*corev1.Service, error) {
						return getSpireAgentService(agent.Spec.Labels), nil
					},
					Harmonize:   operand.HarmonizeService,
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireAgent],
				}),
				operand.Child(&rbacv1.ClusterRole{}, &rbacv1.ClusterRoleList{}, &operand.ChildSpec[*v1alpha1.SpireAgent, *rbacv1.ClusterRole]{
					Name:           "ClusterRole",
					ConditionType:  RBACAvailable,
					SuccessMessage: "All RBAC resources available",
					Desired: func(ctx context.Context, agent *v1alpha1.SpireAgent) (*rbacv1.ClusterRole, error) {
						return getSpireAgentClusterRole(agent.Spec.Labels), nil
					},
				}),
				operand.Child(&rbacv1.ClusterRoleBinding{}, &rbacv1.ClusterRoleBindingList{}, &operand.ChildSpec[*v1alpha1.SpireAgent, *rbacv1.ClusterRoleBinding]{
					Name:           "ClusterRoleBinding",
					ConditionType:  RBACAvailable,
					SuccessMessage: "All RBAC resources available",
					Desired: func(ctx context.Context, agent *v1alpha1.SpireAgent) (*rbacv1.ClusterRoleBinding, error) {
						return getSpireAgentClusterRoleBinding(agent.Spec.Labels), nil
					},
				}),
				operand.Child(&securityv1.SecurityContextConstraints{}, &securityv1.SecurityContextConstraintsList{}, &operand.ChildSpec[*v1alpha1.SpireAgent, *securityv1.SecurityContextConstraints]{
					Name:           "SCC",
					ConditionType:  SecurityContextConstraintsAvailable,
					SuccessMessage: "Spire Agent SCC resources applied",
					// the SCC is always updated, even in create-only mode
					AlwaysUpdate: true,
					Desired: func(ctx context.Context, agent *v1alpha1.SpireAgent) (*securityv1.SecurityContextConstraints, error) {
						return generateSpireAgentSCC(agent), nil
					},
					// Preserve fields set by OpenShift before comparison
					Harmonize: func(existing, desired *securityv1.SecurityContextConstraints) {
						desired.Priority = existing.Priority
						if existing.UserNamespaceLevel != "" {
							desired.UserNamespaceLevel = existing.UserNamespaceLevel
						}
					},
				}),
				operand.Child(&corev1.ConfigMap{}, &corev1.ConfigMapList{}, &operand.ChildSpec[*v1alpha1.SpireAgent, *corev1.ConfigMap]{
					Name:           "ConfigMap",
					ConditionType:  ConfigMapAvailable,
					SuccessMessage: "Spire Agent ConfigMap resources applied",
					Desired: func(ctx context.Context, agent *v1alpha1.SpireAgent) (*corev1.ConfigMap, error) {
						cm, _, err := generateSpireAgentConfigMap(agent, ztwimStasher.RetrieveOrDie(ctx), r.tlsProfileSpec)
						return cm, err
					},
					NeedsUpdate: operand.ConfigMapNeedsUpdate(utils.SpireAgentConfigKey),
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireAgent],
				}),
				operand.Child(&appsv1.DaemonSet{}, &appsv1.DaemonSetList{}, &operand.ChildSpec[*v1alpha1.SpireAgent, *appsv1.DaemonSet]{
					Name:          "DaemonSet",
					ConditionType: DaemonSetAvailable,
					Desired: func(ctx context.Context, agent *v1alpha1.SpireAgent) (*appsv1.DaemonSet, error) {
						// the config hash annotates the pod template to roll
						// the DaemonSet on configuration changes
						_, configHash, err := generateSpireAgentConfigMap(agent, ztwimStasher.RetrieveOrDie(ctx), r.tlsProfileSpec)
						if err != nil {
							return nil, err
						}
						return generateSpireAgentDaemonSet(agent.Spec, ztwimStasher.RetrieveOrDie(ctx), configHash), nil
					},
					NeedsUpdate: func(ctx context.Context, parent client.Object, existing, desired *appsv1.DaemonSet) bool {
						return needsUpdate(*existing, *desired)
					},
					// reflect the DaemonSet readiness on the status
					Reflect: func(ctx context.Context, agent *v1alpha1.SpireAgent, ds *appsv1.DaemonSet, err error) {
						if ds != nil {
							status.RetrieveManager(ctx).CheckDaemonSetHealth(ctx, ds.Name, ds.Namespace, DaemonSetAvailable)
						}
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireAgent],
				}),
				operand.ChildSet(&networkingv1.NetworkPolicy{}, &networkingv1.NetworkPolicyList{}, &operand.ChildSetSpec[*v1alpha1.SpireAgent, *networkingv1.NetworkPolicy]{
					Name: "NetworkPolicies",
					DesiredChildren: func(ctx context.Context, agent *v1alpha1.SpireAgent) ([]*networkingv1.NetworkPolicy, error) {
						if !utils.ManagedNetworkPolicyEnabled(agent.Spec.ManagedNetworkPolicy) {
							// observe the existing policies without managing them
							return nil, reconcilers.OnlyReconcileChildStatus
						}
						policies := make([]*networkingv1.NetworkPolicy, 0, len(spireAgentBaselineNetworkPolicyAssets))
						for _, assetName := range spireAgentBaselineNetworkPolicyAssets {
							policies = append(policies, networkPolicyFromAsset(assetName, agent.Spec.Labels))
						}
						return policies, nil
					},
					IdentifyChild: func(np *networkingv1.NetworkPolicy) string { return np.GetName() },
					NeedsUpdate: func(ctx context.Context, parent client.Object, existing, desired *networkingv1.NetworkPolicy) bool {
						return utils.OperandManagedResourceNeedsUpdate(existing, desired, parent)
					},
					// track the applied policies on the status
					ReflectSet: func(ctx context.Context, agent *v1alpha1.SpireAgent, result reconcilers.ChildSetResult[*networkingv1.NetworkPolicy]) {
						state := v1alpha1.NetworkPolicyManagementUnmanaged
						if utils.ManagedNetworkPolicyEnabled(agent.Spec.ManagedNetworkPolicy) {
							state = v1alpha1.NetworkPolicyManagementManaged
						}
						agent.Status.NetworkPolicy = operand.ReflectNetworkPolicies(ctx, agent.Status.NetworkPolicy, result, "NetworkPolicies", state, len(spireAgentBaselineNetworkPolicyAssets))
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireAgent],
				}),
			},
			After: func(ctx context.Context, agent *v1alpha1.SpireAgent, result reconcile.Result, err error) (reconcile.Result, error) {
				if applyErr := status.RetrieveManager(ctx).ApplyStatus(ctx, agent, status.RetrieveStatusAtGet(ctx), func() *v1alpha1.ConditionalStatus {
					return &agent.Status.ConditionalStatus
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

// needsUpdate returns true if the DaemonSet, including its config hash
// annotation, needs to be updated.
func needsUpdate(current, desired appsv1.DaemonSet) bool {
	if current.Spec.Template.Annotations[spireAgentDaemonSetSpireAgentConfigHashAnnotationKey] != desired.Spec.Template.Annotations[spireAgentDaemonSetSpireAgentConfigHashAnnotationKey] {
		return true
	}
	return utils.ResourceNeedsUpdate(&current, &desired)
}

// syncOwnerReference fetches the ZTWIM 'cluster' CR and adopts the SpireAgent
// CR under it when the owner reference is missing. A missing ZTWIM CR is
// terminal for this reconcile cycle.
func (r *SpireAgentReconciler) syncOwnerReference(ctx context.Context, agent *v1alpha1.SpireAgent) error {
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
	ztwimStasher.Store(ctx, &ztwim)

	// Set ZTWIM as the owner of SpireAgent only if needed
	if utils.NeedsOwnerReferenceUpdate(agent, &ztwim) {
		if err := controllerutil.SetControllerReference(&ztwim, agent, r.scheme); err != nil {
			r.log.Error(err, "failed to set controller reference on SpireAgent")
			statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
				fmt.Sprintf("Failed to set owner reference on SpireAgent: %v", err),
				metav1.ConditionFalse)
			return err
		}

		// Persist the owner reference to the cluster
		if err := r.ctrlClient.Update(ctx, agent); err != nil {
			r.log.Error(err, "failed to update SpireAgent with owner reference")
			statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
				fmt.Sprintf("failed to update SpireAgent with owner reference: %v", err),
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
func (r *SpireAgentReconciler) SetupWithManager(mgr ctrl.Manager) error {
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

	// Use component-specific predicate to only reconcile for node-agent component resources
	controllerManagedResourcePredicates := builder.WithPredicates(utils.ControllerManagedResourcesForComponent(utils.ComponentNodeAgent))

	bldr := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.SpireAgent{}, builder.WithPredicates(utils.GenerationOrOwnerReferenceChangedPredicate)).
		Named(utils.ZeroTrustWorkloadIdentityManagerSpireAgentControllerName).
		Watches(&appsv1.DaemonSet{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.ServiceAccount{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.ClusterRole{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.ClusterRoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&securityv1.SecurityContextConstraints{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&v1alpha1.ZeroTrustWorkloadIdentityManager{}, handler.EnqueueRequestsFromMapFunc(mapFunc), builder.WithPredicates(utils.ZTWIMSpecChangedPredicate)).
		Watches(&networkingv1.NetworkPolicy{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates)

	_, err := bldr.Build(rr)
	return err
}

// handleCreateOnlyMode checks and updates the create-only mode status
func (r *SpireAgentReconciler) handleCreateOnlyMode(agent *v1alpha1.SpireAgent, statusMgr *status.Manager) bool {
	createOnlyMode := utils.IsInCreateOnlyMode()
	if createOnlyMode {
		r.log.Info("Running in create-only mode - will create resources if they don't exist but skip updates")
		statusMgr.AddCondition(utils.CreateOnlyModeStatusType, utils.CreateOnlyModeEnabled,
			"Create-Only Mode is active: Updates are not reconciled to existing resources",
			metav1.ConditionTrue)
	} else {
		existingCondition := apimeta.FindStatusCondition(agent.Status.ConditionalStatus.Conditions, utils.CreateOnlyModeStatusType)
		if existingCondition != nil && existingCondition.Status == metav1.ConditionTrue {
			statusMgr.AddCondition(utils.CreateOnlyModeStatusType, utils.CreateOnlyModeDisabled,
				"Create-only mode is disabled",
				metav1.ConditionFalse)
		}
	}
	return createOnlyMode
}

// validateConfiguration validates SpireAgent configuration including proxy settings
func (r *SpireAgentReconciler) validateConfiguration(ctx context.Context, agent *v1alpha1.SpireAgent, statusMgr *status.Manager) error {
	// Validate proxy configuration - if proxy is enabled, CA bundle ConfigMap must be configured
	if err := r.validateProxyConfiguration(statusMgr); err != nil {
		return err
	}

	return utils.ValidateAndUpdateStatus(
		r.log,
		statusMgr,
		utils.ResourceKindSpireAgent,
		agent.Name,
		agent.Spec.Affinity,
		agent.Spec.Tolerations,
		agent.Spec.NodeSelector,
		agent.Spec.Resources,
		agent.Spec.Labels,
	)
}

// validateProxyConfiguration validates proxy configuration using shared validation logic
func (r *SpireAgentReconciler) validateProxyConfiguration(statusMgr *status.Manager) error {
	result := utils.ValidateProxyConfiguration()

	if !result.Valid {
		r.log.Error(errors.New(result.Reason), result.Message)
		statusMgr.AddCondition(ConfigurationValid, result.Reason, result.Message, metav1.ConditionFalse)
		return fmt.Errorf("proxy configuration invalid: %s", result.Message)
	}
	return nil
}

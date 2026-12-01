package spire_oidc_discovery_provider

import (
	"context"
	"errors"
	"fmt"
	"sync"

	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/go-logr/logr"

	reconcilers "reconciler.io/runtime/reconcilers"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	configv1 "github.com/openshift/api/config/v1"
	routev1 "github.com/openshift/api/route/v1"
	spiffev1alpha1 "github.com/spiffe/spire-controller-manager/api/v1alpha1"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	customClient "github.com/openshift/zero-trust-workload-identity-manager/pkg/client"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/operand"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/status"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
)

const (
	DeploymentAvailable      = "DeploymentAvailable"
	ConfigMapAvailable       = "ConfigMapAvailable"
	ClusterSPIFFEIDAvailable = "ClusterSPIFFEIDAvailable"
	RouteAvailable           = "RouteAvailable"
	RBACAvailable            = "RBACAvailable"
	ConfigurationValid       = "ConfigurationValid"
	ServiceAccountAvailable  = "ServiceAccountAvailable"
	ServiceAvailable         = "ServiceAvailable"
)

const spireOidcDeploymentSpireOidcConfigHashAnnotationKey = "ztwim.openshift.io/spire-oidc-discovery-provider-config-hash"

const oidcDiscoveryProviderRouteName = "spire-oidc-discovery-provider"

// ztwimStasher passes the fetched parent CR between the sub-reconcilers of a
// single request.
var ztwimStasher = reconcilers.NewStasher[*v1alpha1.ZeroTrustWorkloadIdentityManager]("spire-oidc/ztwim")

// SpireOidcDiscoveryProviderReconciler reconciles a SpireOIDCDiscoveryProvider
// object by composing reconciler.io/runtime sub-reconcilers: a
// ResourceReconciler fetches the CR, the ManageStatus advice records the
// outcome conditions, and each operand resource is reconciled from its
// desired state through operand helpers:
//
//	ResourceReconciler fetches the CR and requeues on lookup errors
//	└─ Advice ManageStatus stashes the per-reconcile status manager and
//	   │                 applies collected conditions when the flow ends
//	   └─ Sequence
//	      ├─ SyncOwnerReference adopts the CR under the ZTWIM 'cluster' CR
//	      ├─ Validate           create-only mode and spec validation
//	      ├─ ServiceAccount     ensures the discovery provider SA
//	      ├─ Service            ensures the discovery provider Service
//	      ├─ ClusterSPIFFEIDs   ensures the OIDC and fallback ClusterSPIFFEIDs
//	      ├─ ConfigMap          ensures the discovery provider ConfigMap
//	      ├─ Deployment         ensures the discovery provider Deployment
//	      │                     (hash-annotated) and reflects its readiness
//	      ├─ ExternalCertRBAC   ensures RBAC for the external cert secret
//	      │                     when configured, deleting it otherwise
//	      ├─ Route              ensures the managed Route when enabled (the
//	      │                     Route is deliberately not owned by the CR)
//	      └─ NetworkPolicies    ensures the discovery provider NetworkPolicy
//	                          and tracks the lastApplied status
//
// Validation failures are terminal (the spec must change to make progress):
// they record a Failed Ready condition and halt the sequence without
// requeueing. Transient errors are returned and requeued with backoff.
type SpireOidcDiscoveryProviderReconciler struct {
	ctrlClient     customClient.CustomCtrlClient
	client         client.Client
	ctx            context.Context
	eventRecorder  record.EventRecorder
	log            logr.Logger
	scheme         *runtime.Scheme
	tlsProfileSpec *configv1.TLSProfileSpec

	composeOnce sync.Once
	composed    *reconcilers.ResourceReconciler[*v1alpha1.SpireOIDCDiscoveryProvider]
}

// New returns a new Reconciler instance.
func New(mgr ctrl.Manager, tlsProfileSpec *configv1.TLSProfileSpec) (*SpireOidcDiscoveryProviderReconciler, error) {
	c, err := customClient.NewCustomClient(mgr)
	if err != nil {
		return nil, err
	}
	return &SpireOidcDiscoveryProviderReconciler{
		ctrlClient:     c,
		client:         c.GetClient(),
		ctx:            context.Background(),
		eventRecorder:  mgr.GetEventRecorderFor(utils.ZeroTrustWorkloadIdentityManagerSpireOIDCDiscoveryProviderControllerName),
		log:            ctrl.Log.WithName(utils.ZeroTrustWorkloadIdentityManagerSpireOIDCDiscoveryProviderControllerName),
		scheme:         mgr.GetScheme(),
		tlsProfileSpec: tlsProfileSpec,
	}, nil
}

// Reconcile moves the current state of the cluster closer to the desired
// state. The work is delegated to the composed reconciler.io/runtime tree.
func (r *SpireOidcDiscoveryProviderReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	r.composeOnce.Do(func() { r.composed = r.newResourceReconciler() })
	return r.composed.Reconcile(ctx, req)
}

// newResourceReconciler composes the reconciler.io/runtime tree for the
// SpireOIDCDiscoveryProvider lifecycle. See the
// SpireOidcDiscoveryProviderReconciler doc comment.
func (r *SpireOidcDiscoveryProviderReconciler) newResourceReconciler() *reconcilers.ResourceReconciler[*v1alpha1.SpireOIDCDiscoveryProvider] {
	return &reconcilers.ResourceReconciler[*v1alpha1.SpireOIDCDiscoveryProvider]{
		Name:   "SpireOIDCDiscoveryProvider",
		Type:   &v1alpha1.SpireOIDCDiscoveryProvider{},
		Config: reconcilers.Config{Client: r.client, Recorder: r.eventRecorder},
		// status is persisted by the ManageStatus advice through the status
		// manager, keeping the conflict-aware status write path.
		SkipStatusUpdate: true,
		Reconciler: &reconcilers.Advice[*v1alpha1.SpireOIDCDiscoveryProvider]{
			Name: "ManageStatus",
			Before: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider) (context.Context, reconcile.Result, error) {
				return status.StashManager(operand.InitOutcomes(ctx), status.NewManager(r.ctrlClient), oidc.Status.DeepCopy()), reconcile.Result{}, nil
			},
			Reconciler: reconcilers.Sequence[*v1alpha1.SpireOIDCDiscoveryProvider]{
				&reconcilers.SyncReconciler[*v1alpha1.SpireOIDCDiscoveryProvider]{
					Name: "SyncOwnerReference",
					Sync: r.syncOwnerReference,
				},
				&reconcilers.SyncReconciler[*v1alpha1.SpireOIDCDiscoveryProvider]{
					Name: "Validate",
					Sync: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider) error {
						r.handleCreateOnlyMode(oidc, status.RetrieveManager(ctx))
						if err := r.validateConfiguration(ctx, oidc, status.RetrieveManager(ctx)); err != nil {
							// spec validation failures are terminal, halt without requeueing
							return reconcilers.ErrHaltSubReconcilers
						}
						return nil
					},
				},
				operand.Child(&corev1.ServiceAccount{}, &corev1.ServiceAccountList{}, &operand.ChildSpec[*v1alpha1.SpireOIDCDiscoveryProvider, *corev1.ServiceAccount]{
					Name:           "ServiceAccount",
					ConditionType:  ServiceAccountAvailable,
					SuccessMessage: "All ServiceAccount resources available",
					Desired: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider) (*corev1.ServiceAccount, error) {
						return getSpireOIDCDiscoveryProviderServiceAccount(oidc.Spec.Labels), nil
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireOIDCDiscoveryProvider],
				}),
				operand.Child(&corev1.Service{}, &corev1.ServiceList{}, &operand.ChildSpec[*v1alpha1.SpireOIDCDiscoveryProvider, *corev1.Service]{
					Name:           "Service",
					ConditionType:  ServiceAvailable,
					SuccessMessage: "All Service resources available",
					Desired: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider) (*corev1.Service, error) {
						return getSpireOIDCDiscoveryProviderService(oidc.Spec.Labels), nil
					},
					Harmonize:   operand.HarmonizeService,
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireOIDCDiscoveryProvider],
				}),
				operand.ChildSet(&spiffev1alpha1.ClusterSPIFFEID{}, &spiffev1alpha1.ClusterSPIFFEIDList{}, &operand.ChildSetSpec[*v1alpha1.SpireOIDCDiscoveryProvider, *spiffev1alpha1.ClusterSPIFFEID]{
					Name:           "ClusterSPIFFEIDs",
					ConditionType:  ClusterSPIFFEIDAvailable,
					SuccessMessage: "Spire OIDC and default ClusterSpiffeID resources are ready",
					DesiredChildren: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider) ([]*spiffev1alpha1.ClusterSPIFFEID, error) {
						return []*spiffev1alpha1.ClusterSPIFFEID{
							generateSpireIODCDiscoveryProviderSpiffeID(oidc.Spec.Labels),
							generateDefaultFallbackClusterSPIFFEID(oidc.Spec.Labels),
						}, nil
					},
					IdentifyChild: func(csid *spiffev1alpha1.ClusterSPIFFEID) string { return csid.GetName() },
				}),
				operand.Child(&corev1.ConfigMap{}, &corev1.ConfigMapList{}, &operand.ChildSpec[*v1alpha1.SpireOIDCDiscoveryProvider, *corev1.ConfigMap]{
					Name:           "ConfigMap",
					ConditionType:  ConfigMapAvailable,
					SuccessMessage: "Spire OIDC ConfigMap created",
					Desired: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider) (*corev1.ConfigMap, error) {
						return generateOIDCConfigMapFromCR(oidc, ztwimStasher.RetrieveOrDie(ctx), r.tlsProfileSpec)
					},
					NeedsUpdate: operand.ConfigMapDataHashNeedsUpdate(),
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireOIDCDiscoveryProvider],
				}),
				operand.Child(&appsv1.Deployment{}, &appsv1.DeploymentList{}, &operand.ChildSpec[*v1alpha1.SpireOIDCDiscoveryProvider, *appsv1.Deployment]{
					Name:          "Deployment",
					ConditionType: DeploymentAvailable,
					Desired: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider) (*appsv1.Deployment, error) {
						// the config hash annotates the pod template to roll
						// the Deployment on configuration changes
						cm, err := generateOIDCConfigMapFromCR(oidc, ztwimStasher.RetrieveOrDie(ctx), r.tlsProfileSpec)
						if err != nil {
							return nil, err
						}
						return generateDeployment(oidc, utils.GenerateMapHash(cm.Data)), nil
					},
					NeedsUpdate: func(ctx context.Context, parent client.Object, existing, desired *appsv1.Deployment) bool {
						return needsUpdate(*existing, *desired)
					},
					// reflect the Deployment readiness on the status
					Reflect: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider, deploy *appsv1.Deployment, err error) {
						if deploy != nil {
							status.RetrieveManager(ctx).CheckDeploymentHealth(ctx, deploy.Name, deploy.Namespace, DeploymentAvailable)
						}
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireOIDCDiscoveryProvider],
				}),
				// RBAC for the router's access to the external certificate
				// secret, only while an externalSecretRef is configured
				operand.Child(&rbacv1.Role{}, &rbacv1.RoleList{}, &operand.ChildSpec[*v1alpha1.SpireOIDCDiscoveryProvider, *rbacv1.Role]{
					Name:           "ExternalCertRole",
					ConditionType:  RBACAvailable,
					SuccessMessage: "RBAC resources available",
					Desired: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider) (*rbacv1.Role, error) {
						if oidc.Spec.ExternalSecretRef == "" {
							return nil, nil
						}
						desired := getExternalCertRole(oidc.Spec.Labels)
						// Set the specific secret name in resourceNames
						desired.Rules[0].ResourceNames = []string{oidc.Spec.ExternalSecretRef}
						return desired, nil
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireOIDCDiscoveryProvider],
				}),
				operand.Child(&rbacv1.RoleBinding{}, &rbacv1.RoleBindingList{}, &operand.ChildSpec[*v1alpha1.SpireOIDCDiscoveryProvider, *rbacv1.RoleBinding]{
					Name:           "ExternalCertRoleBinding",
					ConditionType:  RBACAvailable,
					SuccessMessage: "RBAC resources available",
					Desired: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider) (*rbacv1.RoleBinding, error) {
						if oidc.Spec.ExternalSecretRef == "" {
							return nil, nil
						}
						return getExternalCertRoleBinding(oidc.Spec.Labels), nil
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireOIDCDiscoveryProvider],
				}),
				// the Route is deliberately not owned by the CR: it is found
				// by name and only managed while ManagedRoute is enabled
				operand.Child(&routev1.Route{}, &routev1.RouteList{}, &operand.ChildSpec[*v1alpha1.SpireOIDCDiscoveryProvider, *routev1.Route]{
					Name:               "Route",
					ConditionType:      RouteAvailable,
					SuccessMessage:     "Spire OIDC Managed Route is ready",
					SkipOwnerReference: true,
					OurChild:           operand.ByName[*v1alpha1.SpireOIDCDiscoveryProvider, *routev1.Route](oidcDiscoveryProviderRouteName),
					Desired: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider) (*routev1.Route, error) {
						if !utils.StringToBool(oidc.Spec.ManagedRoute) {
							// observe the existing route without managing it
							return nil, reconcilers.OnlyReconcileChildStatus
						}
						return generateOIDCDiscoveryProviderRoute(oidc)
					},
					NeedsUpdate: func(ctx context.Context, parent client.Object, existing, desired *routev1.Route) bool {
						return checkRouteConflict(existing, desired)
					},
					Reflect: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider, route *routev1.Route, err error) {
						if !utils.StringToBool(oidc.Spec.ManagedRoute) {
							status.RetrieveManager(ctx).AddCondition(RouteAvailable, "ManagedRouteDisabled",
								"Spire OIDC Managed Route disabled",
								metav1.ConditionFalse)
						}
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireOIDCDiscoveryProvider],
				}),
				operand.ChildSet(&networkingv1.NetworkPolicy{}, &networkingv1.NetworkPolicyList{}, &operand.ChildSetSpec[*v1alpha1.SpireOIDCDiscoveryProvider, *networkingv1.NetworkPolicy]{
					Name: "NetworkPolicies",
					DesiredChildren: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider) ([]*networkingv1.NetworkPolicy, error) {
						if !utils.ManagedNetworkPolicyEnabled(oidc.Spec.ManagedNetworkPolicy) {
							// observe the existing policies without managing them
							return nil, reconcilers.OnlyReconcileChildStatus
						}
						policies := make([]*networkingv1.NetworkPolicy, 0, len(spireOIDCBaselineNetworkPolicyAssets))
						for _, assetName := range spireOIDCBaselineNetworkPolicyAssets {
							policies = append(policies, networkPolicyFromAsset(assetName, oidc.Spec.Labels))
						}
						return policies, nil
					},
					IdentifyChild: func(np *networkingv1.NetworkPolicy) string { return np.GetName() },
					NeedsUpdate: func(ctx context.Context, parent client.Object, existing, desired *networkingv1.NetworkPolicy) bool {
						return utils.OperandManagedResourceNeedsUpdate(existing, desired, parent)
					},
					// track the applied policies on the status
					ReflectSet: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider, result reconcilers.ChildSetResult[*networkingv1.NetworkPolicy]) {
						state := v1alpha1.NetworkPolicyManagementUnmanaged
						if utils.ManagedNetworkPolicyEnabled(oidc.Spec.ManagedNetworkPolicy) {
							state = v1alpha1.NetworkPolicyManagementManaged
						}
						oidc.Status.NetworkPolicy = operand.ReflectNetworkPolicies(ctx, oidc.Status.NetworkPolicy, result, "NetworkPolicies", state, len(spireOIDCBaselineNetworkPolicyAssets))
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireOIDCDiscoveryProvider],
				}),
			},
			After: func(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider, result reconcile.Result, err error) (reconcile.Result, error) {
				if applyErr := status.RetrieveManager(ctx).ApplyStatus(ctx, oidc, status.RetrieveStatusAtGet(ctx), func() *v1alpha1.ConditionalStatus {
					return &oidc.Status.ConditionalStatus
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

// needsUpdate returns true if the Deployment, including its config hash
// annotation, needs to be updated.
func needsUpdate(current, desired appsv1.Deployment) bool {
	if current.Spec.Template.Annotations[spireOidcDeploymentSpireOidcConfigHashAnnotationKey] != desired.Spec.Template.Annotations[spireOidcDeploymentSpireOidcConfigHashAnnotationKey] {
		return true
	}
	return utils.ResourceNeedsUpdate(&current, &desired)
}

// syncOwnerReference fetches the ZTWIM 'cluster' CR and adopts the
// SpireOIDCDiscoveryProvider CR under it when the owner reference is missing.
// A missing ZTWIM CR is terminal for this reconcile cycle.
func (r *SpireOidcDiscoveryProviderReconciler) syncOwnerReference(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider) error {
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

	// Set ZTWIM as the owner of SpireOidcDiscoveryProvider only if needed
	if utils.NeedsOwnerReferenceUpdate(oidc, &ztwim) {
		if err := controllerutil.SetControllerReference(&ztwim, oidc, r.scheme); err != nil {
			r.log.Error(err, "failed to set controller reference on SpireOidcDiscoveryProvider")
			statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
				fmt.Sprintf("Failed to set owner reference on SpireOidcDiscoveryProvider: %v", err),
				metav1.ConditionFalse)
			return err
		}

		// Persist the owner reference to the cluster
		if err := r.ctrlClient.Update(ctx, oidc); err != nil {
			r.log.Error(err, "failed to update SpireOIDCDiscoveryProvider with owner reference")
			statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
				fmt.Sprintf("Failed to update SpireOIDCDiscoveryProvider with owner reference: %v", err),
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
func (r *SpireOidcDiscoveryProviderReconciler) SetupWithManager(mgr ctrl.Manager) error {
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

	// Use component-specific predicate to only reconcile for discovery component resources
	controllerManagedResourcePredicates := builder.WithPredicates(utils.ControllerManagedResourcesForComponent(utils.ComponentDiscovery))

	bldr := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.SpireOIDCDiscoveryProvider{}, builder.WithPredicates(utils.GenerationOrOwnerReferenceChangedPredicate)).
		Named(utils.ZeroTrustWorkloadIdentityManagerSpireOIDCDiscoveryProviderControllerName).
		Watches(&appsv1.Deployment{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.ServiceAccount{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&routev1.Route{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.Role{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&spiffev1alpha1.ClusterSPIFFEID{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&v1alpha1.ZeroTrustWorkloadIdentityManager{}, handler.EnqueueRequestsFromMapFunc(mapFunc), builder.WithPredicates(utils.ZTWIMSpecChangedPredicate)).
		Watches(&networkingv1.NetworkPolicy{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates)

	_, err := bldr.Build(rr)
	return err
}

// handleCreateOnlyMode checks and updates the create-only mode status
func (r *SpireOidcDiscoveryProviderReconciler) handleCreateOnlyMode(oidc *v1alpha1.SpireOIDCDiscoveryProvider, statusMgr *status.Manager) bool {
	createOnlyMode := utils.IsInCreateOnlyMode()
	if createOnlyMode {
		r.log.Info("Running in create-only mode - will create resources if they don't exist but skip updates")
		statusMgr.AddCondition(utils.CreateOnlyModeStatusType, utils.CreateOnlyModeEnabled,
			"Create-Only Mode is active: Updates are not reconciled to existing resources",
			metav1.ConditionTrue)
	} else {
		existingCondition := apimeta.FindStatusCondition(oidc.Status.ConditionalStatus.Conditions, utils.CreateOnlyModeStatusType)
		if existingCondition != nil && existingCondition.Status == metav1.ConditionTrue {
			statusMgr.AddCondition(utils.CreateOnlyModeStatusType, utils.CreateOnlyModeDisabled,
				"Create-only mode is disabled",
				metav1.ConditionFalse)
		}
	}
	return createOnlyMode
}

// validateConfiguration validates SpireOIDCDiscoveryProvider configuration
func (r *SpireOidcDiscoveryProviderReconciler) validateConfiguration(ctx context.Context, oidc *v1alpha1.SpireOIDCDiscoveryProvider, statusMgr *status.Manager) error {
	// Validate common configuration
	if err := r.validateCommonConfig(oidc, statusMgr); err != nil {
		return err
	}

	// Validate proxy configuration - if proxy is enabled, CA bundle ConfigMap must be configured
	if err := r.validateProxyConfiguration(statusMgr); err != nil {
		return err
	}

	// Validate JWT issuer URL format
	if err := utils.IsValidURL(oidc.Spec.JwtIssuer); err != nil {
		r.log.Error(err, "Invalid JWT issuer URL in SpireOIDCDiscoveryProvider configuration", "jwtIssuer", oidc.Spec.JwtIssuer)
		statusMgr.AddCondition(ConfigurationValid, "InvalidJWTIssuerURL",
			fmt.Sprintf("JWT issuer URL validation failed: %v", err),
			metav1.ConditionFalse)
		return err
	}

	// Only set to true if the condition previously existed as false
	existingCondition := apimeta.FindStatusCondition(oidc.Status.ConditionalStatus.Conditions, ConfigurationValid)
	if existingCondition != nil && existingCondition.Status == metav1.ConditionFalse {
		statusMgr.AddCondition(ConfigurationValid, v1alpha1.ReasonReady,
			"Configuration validation passed",
			metav1.ConditionTrue)
	}
	return nil
}

// validateProxyConfiguration validates proxy configuration using shared validation logic
func (r *SpireOidcDiscoveryProviderReconciler) validateProxyConfiguration(statusMgr *status.Manager) error {
	result := utils.ValidateProxyConfiguration()
	if !result.Valid {
		r.log.Error(errors.New(result.Reason), result.Message)
		statusMgr.AddCondition(ConfigurationValid, result.Reason, result.Message, metav1.ConditionFalse)
		return fmt.Errorf("proxy configuration invalid: %s", result.Message)
	}
	return nil
}

// validateCommonConfig validates common configuration fields
func (r *SpireOidcDiscoveryProviderReconciler) validateCommonConfig(oidc *v1alpha1.SpireOIDCDiscoveryProvider, statusMgr *status.Manager) error {
	return utils.ValidateAndUpdateStatus(
		r.log,
		statusMgr,
		utils.ResourceKindSpireOIDCDiscoveryProvider,
		oidc.Name,
		oidc.Spec.Affinity,
		oidc.Spec.Tolerations,
		oidc.Spec.NodeSelector,
		oidc.Spec.Resources,
		oidc.Spec.Labels,
	)
}

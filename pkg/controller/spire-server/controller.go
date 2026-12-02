package spire_server

import (
	"context"
	"errors"
	"fmt"
	"sync"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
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

	reconcilers "reconciler.io/runtime/reconcilers"

	configv1 "github.com/openshift/api/config/v1"
	routev1 "github.com/openshift/api/route/v1"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	customClient "github.com/openshift/zero-trust-workload-identity-manager/pkg/client"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/operand"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/status"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
)

const (
	// Kubernetes-compliant condition names
	StatefulSetAvailable             = "StatefulSetAvailable"
	ServerConfigMapAvailable         = "ServerConfigMapAvailable"
	ControllerManagerConfigAvailable = "ControllerManagerConfigAvailable"
	BundleConfigAvailable            = "BundleConfigAvailable"
	TTLConfigurationValid            = "TTLConfigurationValid"
	ConfigurationValid               = "ConfigurationValid"
	ServiceAccountAvailable          = "ServiceAccountAvailable"
	ServiceAvailable                 = "ServiceAvailable"
	RBACAvailable                    = "RBACAvailable"
	ValidatingWebhookAvailable       = "ValidatingWebhookAvailable"
	RouteAvailable                   = "RouteAvailable"
)

const (
	federationRouteName                 = "spire-server-federation"
	spireServerServiceName              = "spire-server"
	spireControllerManagerServiceName   = "spire-controller-manager-webhook"
	spireServerConfigMapName            = "spire-server"
	spireControllerManagerConfigMapName = "spire-controller-manager"
)

// ztwimStasher passes the fetched parent CR between the sub-reconcilers of a
// single request.
var ztwimStasher = reconcilers.NewStasher[*v1alpha1.ZeroTrustWorkloadIdentityManager]("spire-server/ztwim")

// SpireServerReconciler reconciles a SpireServer object by composing
// reconciler.io/runtime sub-reconcilers: a ResourceReconciler fetches the CR,
// the ManageStatus advice records the outcome conditions, and each operand
// resource is reconciled from its desired state through operand helpers:
//
//	ResourceReconciler fetches the CR and requeues on lookup errors
//	└─ Advice ManageStatus stashes the per-reconcile status manager and
//	   │                 applies collected conditions when the flow ends
//	   └─ Sequence
//	      ├─ SyncOwnerReference adopts the CR under the ZTWIM 'cluster' CR
//	      ├─ Validate           create-only mode, spec and TTL validation
//	      ├─ ServiceAccount     ensures the spire-server SA
//	      ├─ Service            ensures the spire-server and webhook Services
//	      ├─ RBAC               ensures the spire-server, bundle and controller
//	      │                     manager RBAC (external cert RBAC only while an
//	      │                     externalSecretRef is configured)
//	      ├─ Webhook            ensures the validating webhook configuration
//	      ├─ ServerConfigMap    ensures the spire-server ConfigMap
//	      ├─ ControllerManagerConfigMap ensures the controller-manager ConfigMap
//	      ├─ BundleConfigMap    ensures the (never updated) SPIRE bundle
//	      │                     ConfigMap the spire-server publishes to
//	      ├─ StatefulSet       ensures the spire-server StatefulSet
//	      │                     (hash-annotated) and reflects its readiness
//	      ├─ Route             ensures the federation Route when enabled (the
//	      │                     Route is deliberately not owned by the CR)
//	      └─ NetworkPolicies   ensures the spire-server NetworkPolicies
//	                          (federation ingress only while federation is
//	                          configured) and tracks the lastApplied status
//
// Validation failures are terminal (the spec must change to make progress):
// they record a Failed Ready condition and halt the sequence without
// requeueing. Transient errors are returned and requeued with backoff.
type SpireServerReconciler struct {
	ctrlClient     customClient.CustomCtrlClient
	client         client.Client
	ctx            context.Context
	eventRecorder  record.EventRecorder
	log            logr.Logger
	scheme         *runtime.Scheme
	tlsProfileSpec *configv1.TLSProfileSpec

	composeOnce sync.Once
	composed    *reconcilers.ResourceReconciler[*v1alpha1.SpireServer]
}

// New returns a new Reconciler instance.
func New(mgr ctrl.Manager, tlsProfileSpec *configv1.TLSProfileSpec) (*SpireServerReconciler, error) {
	c, err := customClient.NewCustomClient(mgr)
	if err != nil {
		return nil, err
	}
	return &SpireServerReconciler{
		ctrlClient:     c,
		client:         c.GetClient(),
		ctx:            context.Background(),
		eventRecorder:  mgr.GetEventRecorderFor(utils.ZeroTrustWorkloadIdentityManagerSpireServerControllerName),
		log:            ctrl.Log.WithName(utils.ZeroTrustWorkloadIdentityManagerSpireServerControllerName),
		scheme:         mgr.GetScheme(),
		tlsProfileSpec: tlsProfileSpec,
	}, nil
}

// Reconcile moves the current state of the cluster closer to the desired
// state. The work is delegated to the composed reconciler.io/runtime tree.
func (r *SpireServerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	r.composeOnce.Do(func() { r.composed = r.newResourceReconciler() })
	return r.composed.Reconcile(ctx, req)
}

// newResourceReconciler composes the reconciler.io/runtime tree for the
// SpireServer lifecycle. See the SpireServerReconciler doc comment.
func (r *SpireServerReconciler) newResourceReconciler() *reconcilers.ResourceReconciler[*v1alpha1.SpireServer] {
	return &reconcilers.ResourceReconciler[*v1alpha1.SpireServer]{
		Name:   "SpireServer",
		Type:   &v1alpha1.SpireServer{},
		Config: reconcilers.Config{Client: r.client, Recorder: r.eventRecorder},
		// status is persisted by the ManageStatus advice through the status
		// manager, keeping the conflict-aware status write path.
		SkipStatusUpdate: true,
		Reconciler: &reconcilers.Advice[*v1alpha1.SpireServer]{
			Name: "ManageStatus",
			Before: func(ctx context.Context, server *v1alpha1.SpireServer) (context.Context, reconcile.Result, error) {
				return status.StashManager(operand.InitOutcomes(ctx), status.NewManager(r.ctrlClient), server.Status.DeepCopy()), reconcile.Result{}, nil
			},
			Reconciler: reconcilers.Sequence[*v1alpha1.SpireServer]{
				&reconcilers.SyncReconciler[*v1alpha1.SpireServer]{
					Name: "SyncOwnerReference",
					Sync: r.syncOwnerReference,
				},
				&reconcilers.SyncReconciler[*v1alpha1.SpireServer]{
					Name: "Validate",
					Sync: func(ctx context.Context, server *v1alpha1.SpireServer) error {
						r.handleCreateOnlyMode(server, status.RetrieveManager(ctx))
						if err := r.validateConfiguration(ctx, server, status.RetrieveManager(ctx), ztwimStasher.RetrieveOrDie(ctx)); err != nil {
							// spec validation failures are terminal, halt without requeueing
							return reconcilers.ErrHaltSubReconcilers
						}
						if err := r.handleTTLValidation(ctx, server, status.RetrieveManager(ctx)); err != nil {
							// TTL validation failures are terminal, halt without requeueing
							return reconcilers.ErrHaltSubReconcilers
						}
						return nil
					},
				},
				operand.Child(&corev1.ServiceAccount{}, &corev1.ServiceAccountList{}, &operand.ChildSpec[*v1alpha1.SpireServer, *corev1.ServiceAccount]{
					Name:           "ServiceAccount",
					ConditionType:  ServiceAccountAvailable,
					SuccessMessage: "All ServiceAccount resources available",
					Desired: func(ctx context.Context, server *v1alpha1.SpireServer) (*corev1.ServiceAccount, error) {
						return getSpireServerServiceAccount(server.Spec.Labels), nil
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireServer],
				}),
				operand.Child(&corev1.Service{}, &corev1.ServiceList{}, &operand.ChildSpec[*v1alpha1.SpireServer, *corev1.Service]{
					Name:           "SpireServerService",
					ConditionType:  ServiceAvailable,
					SuccessMessage: "All Service resources available",
					Desired: func(ctx context.Context, server *v1alpha1.SpireServer) (*corev1.Service, error) {
						return getSpireServerService(&server.Spec), nil
					},
					Harmonize:   operand.HarmonizeService,
					OurChild:    operand.ByName[*v1alpha1.SpireServer, *corev1.Service](spireServerServiceName),
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireServer],
				}),
				operand.Child(&corev1.Service{}, &corev1.ServiceList{}, &operand.ChildSpec[*v1alpha1.SpireServer, *corev1.Service]{
					Name:           "ControllerManagerService",
					ConditionType:  ServiceAvailable,
					SuccessMessage: "All Service resources available",
					Desired: func(ctx context.Context, server *v1alpha1.SpireServer) (*corev1.Service, error) {
						return getSpireControllerManagerWebhookService(server.Spec.Labels), nil
					},
					Harmonize:   operand.HarmonizeService,
					OurChild:    operand.ByName[*v1alpha1.SpireServer, *corev1.Service](spireControllerManagerServiceName),
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireServer],
				}),
				operand.ChildSet(&rbacv1.ClusterRole{}, &rbacv1.ClusterRoleList{}, &operand.ChildSetSpec[*v1alpha1.SpireServer, *rbacv1.ClusterRole]{
					Name:           "ClusterRoles",
					ConditionType:  RBACAvailable,
					SuccessMessage: "All RBAC resources available",
					DesiredChildren: func(ctx context.Context, server *v1alpha1.SpireServer) ([]*rbacv1.ClusterRole, error) {
						desired := []*rbacv1.ClusterRole{
							getSpireServerClusterRole(server.Spec.Labels),
							getSpireControllerManagerClusterRole(server.Spec.Labels),
						}
						if server.Spec.UpstreamAuthority != nil && server.Spec.UpstreamAuthority.CertManager != nil {
							desired[0].Rules = append(desired[0].Rules, rbacv1.PolicyRule{
								APIGroups: []string{"cert-manager.io"},
								Resources: []string{"certificaterequests"},
								Verbs:     []string{"create", "get", "list", "delete"},
							})
						}
						return desired, nil
					},
					IdentifyChild: func(cr *rbacv1.ClusterRole) string { return cr.GetName() },
				}),
				operand.ChildSet(&rbacv1.ClusterRoleBinding{}, &rbacv1.ClusterRoleBindingList{}, &operand.ChildSetSpec[*v1alpha1.SpireServer, *rbacv1.ClusterRoleBinding]{
					Name:           "ClusterRoleBindings",
					ConditionType:  RBACAvailable,
					SuccessMessage: "All RBAC resources available",
					DesiredChildren: func(ctx context.Context, server *v1alpha1.SpireServer) ([]*rbacv1.ClusterRoleBinding, error) {
						return []*rbacv1.ClusterRoleBinding{
							getSpireServerClusterRoleBinding(server.Spec.Labels),
							getSpireControllerManagerClusterRoleBinding(server.Spec.Labels),
						}, nil
					},
					IdentifyChild: func(crb *rbacv1.ClusterRoleBinding) string { return crb.GetName() },
				}),
				operand.ChildSet(&rbacv1.Role{}, &rbacv1.RoleList{}, &operand.ChildSetSpec[*v1alpha1.SpireServer, *rbacv1.Role]{
					Name:           "Roles",
					ConditionType:  RBACAvailable,
					SuccessMessage: "All RBAC resources available",
					DesiredChildren: func(ctx context.Context, server *v1alpha1.SpireServer) ([]*rbacv1.Role, error) {
						desired := []*rbacv1.Role{
							getSpireBundleRole(server.Spec.Labels),
							getSpireControllerManagerLeaderElectionRole(server.Spec.Labels),
						}
						// external cert RBAC only while an externalSecretRef
						// is configured for federation over https_web
						if externalSecretRef := getExternalSecretRefFromServer(server); externalSecretRef != "" {
							role := getSpireServerExternalCertRole(server.Spec.Labels)
							role.Rules[0].ResourceNames = []string{externalSecretRef}
							desired = append(desired, role)
						}
						return desired, nil
					},
					IdentifyChild: func(role *rbacv1.Role) string { return role.GetName() },
					ListOptions:   operand.InOperatorNamespace[*v1alpha1.SpireServer],
				}),
				operand.ChildSet(&rbacv1.RoleBinding{}, &rbacv1.RoleBindingList{}, &operand.ChildSetSpec[*v1alpha1.SpireServer, *rbacv1.RoleBinding]{
					Name:           "RoleBindings",
					ConditionType:  RBACAvailable,
					SuccessMessage: "All RBAC resources available",
					DesiredChildren: func(ctx context.Context, server *v1alpha1.SpireServer) ([]*rbacv1.RoleBinding, error) {
						desired := []*rbacv1.RoleBinding{
							getSpireBundleRoleBinding(server.Spec.Labels),
							getSpireControllerManagerLeaderElectionRoleBinding(server.Spec.Labels),
						}
						if getExternalSecretRefFromServer(server) != "" {
							desired = append(desired, getSpireServerExternalCertRoleBinding(server.Spec.Labels))
						}
						return desired, nil
					},
					IdentifyChild: func(rb *rbacv1.RoleBinding) string { return rb.GetName() },
					ListOptions:   operand.InOperatorNamespace[*v1alpha1.SpireServer],
				}),
				operand.Child(&admissionregistrationv1.ValidatingWebhookConfiguration{}, &admissionregistrationv1.ValidatingWebhookConfigurationList{}, &operand.ChildSpec[*v1alpha1.SpireServer, *admissionregistrationv1.ValidatingWebhookConfiguration]{
					Name:           "Webhook",
					ConditionType:  ValidatingWebhookAvailable,
					SuccessMessage: "All ValidatingWebhookConfiguration resources available",
					Desired: func(ctx context.Context, server *v1alpha1.SpireServer) (*admissionregistrationv1.ValidatingWebhookConfiguration, error) {
						return getSpireControllerManagerValidatingWebhookConfiguration(server.Spec.Labels), nil
					},
					// Preserve Kubernetes-managed and injected fields before comparison
					Harmonize: harmonizeWebhook,
				}),
				operand.Child(&corev1.ConfigMap{}, &corev1.ConfigMapList{}, &operand.ChildSpec[*v1alpha1.SpireServer, *corev1.ConfigMap]{
					Name:           "ServerConfigMap",
					ConditionType:  ServerConfigMapAvailable,
					SuccessMessage: "SpireServer config map resources applied",
					Desired: func(ctx context.Context, server *v1alpha1.SpireServer) (*corev1.ConfigMap, error) {
						return generateSpireServerConfigMap(&server.Spec, ztwimStasher.RetrieveOrDie(ctx), r.tlsProfileSpec)
					},
					NeedsUpdate: operand.ConfigMapNeedsUpdate(utils.SpireServerConfigKey),
					OurChild:    operand.ByName[*v1alpha1.SpireServer, *corev1.ConfigMap](spireServerConfigMapName),
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireServer],
				}),
				operand.Child(&corev1.ConfigMap{}, &corev1.ConfigMapList{}, &operand.ChildSpec[*v1alpha1.SpireServer, *corev1.ConfigMap]{
					Name:           "ControllerManagerConfigMap",
					ConditionType:  ControllerManagerConfigAvailable,
					SuccessMessage: "spire controller manager config map resources applied",
					Desired: func(ctx context.Context, server *v1alpha1.SpireServer) (*corev1.ConfigMap, error) {
						configYAML, err := generateSpireControllerManagerConfigYaml(&server.Spec, ztwimStasher.RetrieveOrDie(ctx), r.tlsProfileSpec)
						if err != nil {
							return nil, err
						}
						return generateControllerManagerConfigMap(configYAML), nil
					},
					NeedsUpdate: operand.ConfigMapNeedsUpdate(utils.SpireControllerManagerConfigKey),
					OurChild:    operand.ByName[*v1alpha1.SpireServer, *corev1.ConfigMap](spireControllerManagerConfigMapName),
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireServer],
				}),
				operand.Child(&corev1.ConfigMap{}, &corev1.ConfigMapList{}, &operand.ChildSpec[*v1alpha1.SpireServer, *corev1.ConfigMap]{
					Name:                "BundleConfigMap",
					ConditionType:       BundleConfigAvailable,
					SuccessMessage:      "spire bundle config map resources applied",
					NeverUpdate:         true,
					IgnoreAlreadyExists: true,
					Desired: func(ctx context.Context, server *v1alpha1.SpireServer) (*corev1.ConfigMap, error) {
						// the SPIRE server's k8sbundle notifier owns the
						// contents; only the existence of the ConfigMap is
						// guaranteed here
						return generateSpireBundleConfigMap(&server.Spec, ztwimStasher.RetrieveOrDie(ctx))
					},
					// the bundle ConfigMap is named by the ZTWIM spec; it is the
					// only managed ConfigMap that is neither of the two
					// fixed-name configuration ConfigMaps
					OurChild: func(resource *v1alpha1.SpireServer, child *corev1.ConfigMap) bool {
						return child.GetName() != spireServerConfigMapName && child.GetName() != spireControllerManagerConfigMapName
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireServer],
				}),
				operand.Child(&appsv1.StatefulSet{}, &appsv1.StatefulSetList{}, &operand.ChildSpec[*v1alpha1.SpireServer, *appsv1.StatefulSet]{
					Name:          "StatefulSet",
					ConditionType: StatefulSetAvailable,
					Desired: func(ctx context.Context, server *v1alpha1.SpireServer) (*appsv1.StatefulSet, error) {
						// the config hashes annotate the pod template to
						// roll the StatefulSet on configuration changes
						ztwim := ztwimStasher.RetrieveOrDie(ctx)
						serverConfJSON, err := marshalToJSON(generateServerConfMap(&server.Spec, ztwim, r.tlsProfileSpec))
						if err != nil {
							return nil, err
						}
						controllerManagerYAML, err := generateSpireControllerManagerConfigYaml(&server.Spec, ztwim, r.tlsProfileSpec)
						if err != nil {
							return nil, err
						}
						return GenerateSpireServerStatefulSet(&server.Spec, generateConfigHash(serverConfJSON), generateConfigHashFromString(controllerManagerYAML)), nil
					},
					NeedsUpdate: func(ctx context.Context, parent client.Object, existing, desired *appsv1.StatefulSet) bool {
						return needsUpdate(*existing, *desired)
					},
					// reflect the StatefulSet readiness on the status
					Reflect: func(ctx context.Context, server *v1alpha1.SpireServer, sts *appsv1.StatefulSet, err error) {
						if sts != nil {
							status.RetrieveManager(ctx).CheckStatefulSetHealth(ctx, sts.Name, sts.Namespace, StatefulSetAvailable)
						}
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireServer],
				}),
				// the Route is deliberately not owned by the CR: it is found
				// by name and only managed while federation is configured
				// with a managed route
				operand.Child(&routev1.Route{}, &routev1.RouteList{}, &operand.ChildSpec[*v1alpha1.SpireServer, *routev1.Route]{
					Name:               "Route",
					ConditionType:      RouteAvailable,
					SuccessMessage:     "Federation route is ready",
					SkipOwnerReference: true,
					OurChild:           operand.ByName[*v1alpha1.SpireServer, *routev1.Route](federationRouteName),
					Desired: func(ctx context.Context, server *v1alpha1.SpireServer) (*routev1.Route, error) {
						if server.Spec.Federation == nil || !utils.StringToBool(server.Spec.Federation.ManagedRoute) {
							// observe the existing route without managing it
							return nil, reconcilers.OnlyReconcileChildStatus
						}
						return generateFederationRoute(server, ztwimStasher.RetrieveOrDie(ctx)), nil
					},
					NeedsUpdate: func(ctx context.Context, parent client.Object, existing, desired *routev1.Route) bool {
						return checkFederationRouteConflict(existing, desired)
					},
					Reflect: func(ctx context.Context, server *v1alpha1.SpireServer, route *routev1.Route, err error) {
						if server.Spec.Federation != nil && !utils.StringToBool(server.Spec.Federation.ManagedRoute) {
							status.RetrieveManager(ctx).AddCondition(RouteAvailable, "FederationRouteDisabled",
								"Federation managed route disabled",
								metav1.ConditionFalse)
						}
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireServer],
				}),
				operand.ChildSet(&networkingv1.NetworkPolicy{}, &networkingv1.NetworkPolicyList{}, &operand.ChildSetSpec[*v1alpha1.SpireServer, *networkingv1.NetworkPolicy]{
					Name: "NetworkPolicies",
					DesiredChildren: func(ctx context.Context, server *v1alpha1.SpireServer) ([]*networkingv1.NetworkPolicy, error) {
						if !utils.ManagedNetworkPolicyEnabled(server.Spec.ManagedNetworkPolicy) {
							// observe the existing policies without managing them
							return nil, reconcilers.OnlyReconcileChildStatus
						}
						policies := make([]*networkingv1.NetworkPolicy, 0, len(spireServerBaselineNetworkPolicyAssets)+len(spireServerFederationNetworkPolicyAssets))
						for _, assetName := range spireServerBaselineNetworkPolicyAssets {
							policies = append(policies, networkPolicyFromAsset(assetName, server.Spec.Labels))
						}
						// the federation ingress policy only exists while
						// federation is configured
						if server.Spec.Federation != nil {
							for _, assetName := range spireServerFederationNetworkPolicyAssets {
								policies = append(policies, networkPolicyFromAsset(assetName, server.Spec.Labels))
							}
						}
						return policies, nil
					},
					IdentifyChild: func(np *networkingv1.NetworkPolicy) string { return np.GetName() },
					NeedsUpdate: func(ctx context.Context, parent client.Object, existing, desired *networkingv1.NetworkPolicy) bool {
						return utils.OperandManagedResourceNeedsUpdate(existing, desired, parent)
					},
					// track the applied policies on the status
					ReflectSet: func(ctx context.Context, server *v1alpha1.SpireServer, result reconcilers.ChildSetResult[*networkingv1.NetworkPolicy]) {
						state := v1alpha1.NetworkPolicyManagementUnmanaged
						if utils.ManagedNetworkPolicyEnabled(server.Spec.ManagedNetworkPolicy) {
							state = v1alpha1.NetworkPolicyManagementManaged
						}
						capacity := len(spireServerBaselineNetworkPolicyAssets) + len(spireServerFederationNetworkPolicyAssets)
						server.Status.NetworkPolicy = operand.ReflectNetworkPolicies(ctx, server.Status.NetworkPolicy, result, "NetworkPolicies", state, capacity)
					},
					ListOptions: operand.InOperatorNamespace[*v1alpha1.SpireServer],
				}),
			},
			After: func(ctx context.Context, server *v1alpha1.SpireServer, result reconcile.Result, err error) (reconcile.Result, error) {
				if applyErr := status.RetrieveManager(ctx).ApplyStatus(ctx, server, status.RetrieveStatusAtGet(ctx), func() *v1alpha1.ConditionalStatus {
					return &server.Status.ConditionalStatus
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

// harmonizeWebhook copies the Kubernetes-managed and injected webhook fields
// onto the desired resource before comparison and update.
func harmonizeWebhook(existing, desired *admissionregistrationv1.ValidatingWebhookConfiguration) {
	for i := range desired.Webhooks {
		if i >= len(existing.Webhooks) {
			break
		}
		// Preserve caBundle - typically injected by cert-manager or service-ca-operator
		if len(existing.Webhooks[i].ClientConfig.CABundle) > 0 {
			desired.Webhooks[i].ClientConfig.CABundle = existing.Webhooks[i].ClientConfig.CABundle
		}
		// Preserve Kubernetes defaults
		if existing.Webhooks[i].MatchPolicy != nil {
			desired.Webhooks[i].MatchPolicy = existing.Webhooks[i].MatchPolicy
		}
		if existing.Webhooks[i].TimeoutSeconds != nil {
			desired.Webhooks[i].TimeoutSeconds = existing.Webhooks[i].TimeoutSeconds
		}
		if existing.Webhooks[i].NamespaceSelector != nil {
			desired.Webhooks[i].NamespaceSelector = existing.Webhooks[i].NamespaceSelector
		}
		if existing.Webhooks[i].ObjectSelector != nil {
			desired.Webhooks[i].ObjectSelector = existing.Webhooks[i].ObjectSelector
		}
		// Preserve scope and port in rules and service
		for j := range desired.Webhooks[i].Rules {
			if j < len(existing.Webhooks[i].Rules) && existing.Webhooks[i].Rules[j].Scope != nil {
				desired.Webhooks[i].Rules[j].Scope = existing.Webhooks[i].Rules[j].Scope
			}
		}
		if existing.Webhooks[i].ClientConfig.Service != nil && desired.Webhooks[i].ClientConfig.Service != nil {
			if existing.Webhooks[i].ClientConfig.Service.Port != nil {
				desired.Webhooks[i].ClientConfig.Service.Port = existing.Webhooks[i].ClientConfig.Service.Port
			}
		}
	}
}

// syncOwnerReference fetches the ZTWIM 'cluster' CR and adopts the SpireServer
// CR under it when the owner reference is missing. A missing ZTWIM CR is
// terminal for this reconcile cycle.
func (r *SpireServerReconciler) syncOwnerReference(ctx context.Context, server *v1alpha1.SpireServer) error {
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

	// Set ZTWIM as the owner of SpireServer only if needed
	if utils.NeedsOwnerReferenceUpdate(server, &ztwim) {
		if err := controllerutil.SetControllerReference(&ztwim, server, r.scheme); err != nil {
			r.log.Error(err, "failed to set controller reference on SpireServer")
			statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
				fmt.Sprintf("Failed to set owner reference on SpireServer: %v", err),
				metav1.ConditionFalse)
			return err
		}

		// Persist the owner reference to the cluster
		if err := r.ctrlClient.Update(ctx, server); err != nil {
			r.log.Error(err, "failed to update SpireServer with owner reference")
			statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
				fmt.Sprintf("Failed to update SpireServer with owner reference: %v", err),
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
func (r *SpireServerReconciler) SetupWithManager(mgr ctrl.Manager) error {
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

	// Use component-specific predicate to only reconcile for control-plane component resources
	controllerManagedResourcePredicates := builder.WithPredicates(utils.ControllerManagedResourcesForComponent(utils.ComponentControlPlane))

	bldr := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.SpireServer{}, builder.WithPredicates(utils.GenerationOrOwnerReferenceChangedPredicate)).
		Named(utils.ZeroTrustWorkloadIdentityManagerSpireServerControllerName).
		Watches(&appsv1.StatefulSet{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.ServiceAccount{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.ClusterRole{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.ClusterRoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.Role{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&admissionregistrationv1.ValidatingWebhookConfiguration{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&v1alpha1.ZeroTrustWorkloadIdentityManager{}, handler.EnqueueRequestsFromMapFunc(mapFunc), builder.WithPredicates(utils.ZTWIMSpecChangedPredicate)).
		Watches(&routev1.Route{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&networkingv1.NetworkPolicy{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates)

	_, err := bldr.Build(rr)
	return err
}

// handleCreateOnlyMode checks and updates the create-only mode status
func (r *SpireServerReconciler) handleCreateOnlyMode(server *v1alpha1.SpireServer, statusMgr *status.Manager) bool {
	createOnlyMode := utils.IsInCreateOnlyMode()
	if createOnlyMode {
		r.log.Info("Running in create-only mode - will create resources if they don't exist but skip updates")
		statusMgr.AddCondition(utils.CreateOnlyModeStatusType, utils.CreateOnlyModeEnabled,
			"Create-Only Mode is active: Updates are not reconciled to existing resources",
			metav1.ConditionTrue)
	} else {
		existingCondition := apimeta.FindStatusCondition(server.Status.ConditionalStatus.Conditions, utils.CreateOnlyModeStatusType)
		if existingCondition != nil && existingCondition.Status == metav1.ConditionTrue {
			statusMgr.AddCondition(utils.CreateOnlyModeStatusType, utils.CreateOnlyModeDisabled,
				"Create-only mode is disabled",
				metav1.ConditionFalse)
		}
	}
	return createOnlyMode
}

// validateConfiguration validates the SpireServer configuration
func (r *SpireServerReconciler) validateConfiguration(ctx context.Context, server *v1alpha1.SpireServer, statusMgr *status.Manager, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager) error {
	// Validate common configuration (affinity, tolerations, node selector, resources, labels)
	if err := r.validateCommonConfig(server, statusMgr); err != nil {
		return err
	}

	// Validate proxy configuration - if proxy is enabled, CA bundle ConfigMap must be configured
	if err := r.validateProxyConfiguration(statusMgr); err != nil {
		return err
	}

	// Validate JWT issuer URL format
	if err := utils.IsValidURL(server.Spec.JwtIssuer); err != nil {
		r.log.Error(err, "Invalid JWT issuer URL in SpireServer configuration", "jwtIssuer", server.Spec.JwtIssuer)
		statusMgr.AddCondition(ConfigurationValid, "InvalidJWTIssuerURL",
			fmt.Sprintf("JWT issuer URL validation failed: %v", err),
			metav1.ConditionFalse)
		return err
	}

	if server.Spec.Federation != nil {
		if err := validateFederationConfig(server.Spec.Federation, ztwim.Spec.TrustDomain); err != nil {
			r.log.Error(err, "Invalid federation configuration", "trustDomain", ztwim.Spec.TrustDomain)
			statusMgr.AddCondition(ConfigurationValid, "InvalidFederationConfiguration",
				fmt.Sprintf("Federation configuration validation failed: %v", err),
				metav1.ConditionFalse)
			return err
		}
	}

	if server.Spec.UpstreamAuthority != nil {
		if err := validateUpstreamAuthority(server.Spec.UpstreamAuthority); err != nil {
			r.log.Error(err, "Invalid upstream authority configuration")
			statusMgr.AddCondition(ConfigurationValid, "InvalidUpstreamAuthorityConfiguration",
				fmt.Sprintf("Upstream authority configuration validation failed: %v", err),
				metav1.ConditionFalse)
			return err
		}
	}

	// Only set to true if the condition previously existed as false
	existingCondition := apimeta.FindStatusCondition(server.Status.ConditionalStatus.Conditions, ConfigurationValid)
	if existingCondition != nil && existingCondition.Status == metav1.ConditionFalse {
		statusMgr.AddCondition(ConfigurationValid, v1alpha1.ReasonReady,
			"Configuration validation passed",
			metav1.ConditionTrue)
	}
	return nil
}

// validateCommonConfig validates common configuration fields (affinity, tolerations, nodeSelector, resources, labels)
func (r *SpireServerReconciler) validateCommonConfig(server *v1alpha1.SpireServer, statusMgr *status.Manager) error {
	return utils.ValidateAndUpdateStatus(
		r.log,
		statusMgr,
		utils.ResourceKindSpireServer,
		server.Name,
		server.Spec.Affinity,
		server.Spec.Tolerations,
		server.Spec.NodeSelector,
		server.Spec.Resources,
		server.Spec.Labels,
	)
}

// validateProxyConfiguration validates proxy configuration using shared validation logic
func (r *SpireServerReconciler) validateProxyConfiguration(statusMgr *status.Manager) error {
	result := utils.ValidateProxyConfiguration()
	if !result.Valid {
		r.log.Error(errors.New(result.Reason), result.Message)
		statusMgr.AddCondition(ConfigurationValid, result.Reason, result.Message, metav1.ConditionFalse)
		return fmt.Errorf("proxy configuration invalid: %s", result.Message)
	}
	return nil
}

// needsUpdate returns true if the StatefulSet, including its config hash
// annotations, needs to be updated.
func needsUpdate(current, desired appsv1.StatefulSet) bool {
	if current.Spec.Template.Annotations[spireServerStatefulSetSpireServerConfigHashAnnotationKey] != desired.Spec.Template.Annotations[spireServerStatefulSetSpireServerConfigHashAnnotationKey] {
		return true
	} else if current.Spec.Template.Annotations[spireServerStatefulSetSpireControllerManagerConfigHashAnnotationKey] != desired.Spec.Template.Annotations[spireServerStatefulSetSpireControllerManagerConfigHashAnnotationKey] {
		return true
	}
	return utils.ResourceNeedsUpdate(&current, &desired)
}

// handleTTLValidation performs TTL validation and handles warnings, events, and status updates
func (r *SpireServerReconciler) handleTTLValidation(ctx context.Context, server *v1alpha1.SpireServer, statusMgr *status.Manager) error {
	ttlValidationResult := validateTTLDurationsWithWarnings(&server.Spec)

	if ttlValidationResult.Error != nil {
		r.log.Error(ttlValidationResult.Error, "TTL validation failed")
		statusMgr.AddCondition(TTLConfigurationValid, "TTLValidationFailed",
			ttlValidationResult.Error.Error(),
			metav1.ConditionFalse)
		return ttlValidationResult.Error
	}

	// Handle warnings
	if len(ttlValidationResult.Warnings) > 0 {
		// Log each warning
		for _, warning := range ttlValidationResult.Warnings {
			r.log.Info("TTL configuration warning", "warning", warning)
		}

		// Record events for each warning
		for _, warning := range ttlValidationResult.Warnings {
			r.eventRecorder.Event(server, corev1.EventTypeWarning, "TTLConfigurationWarning", warning)
		}

		// Set status condition with warning
		statusMgr.AddCondition(TTLConfigurationValid, "TTLValidationWarning",
			ttlValidationResult.StatusMessage,
			metav1.ConditionTrue)
	} else {
		// No warnings - set success status
		statusMgr.AddCondition(TTLConfigurationValid, "TTLValidationSucceeded",
			"TTL configuration is valid",
			metav1.ConditionTrue)
	}

	return nil
}

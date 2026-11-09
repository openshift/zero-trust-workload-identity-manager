package spire_server

import (
	"context"
	"errors"
	"fmt"
	"time"

	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/go-logr/logr"
	spiffev1alpha1 "github.com/spiffe/spire-controller-manager/api/v1alpha1"

	configv1 "github.com/openshift/api/config/v1"
	routev1 "github.com/openshift/api/route/v1"
	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	customClient "github.com/openshift/zero-trust-workload-identity-manager/pkg/client"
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
	ManagedGRPCRouteAvailable        = "ManagedGRPCRouteAvailable"
	DownstreamClustersValid          = "DownstreamClustersValid"
	UpstreamAgentAvailable           = "UpstreamAgentAvailable"
	spireServerPodName               = "spire-server-0"
)

// SpireServerReconciler reconciles a SpireServer object
type SpireServerReconciler struct {
	ctrlClient     customClient.CustomCtrlClient
	ctx            context.Context
	eventRecorder  record.EventRecorder
	log            logr.Logger
	scheme         *runtime.Scheme
	tlsProfileSpec *configv1.TLSProfileSpec
}

// New returns a new Reconciler instance.
func New(mgr ctrl.Manager, tlsProfileSpec *configv1.TLSProfileSpec) (*SpireServerReconciler, error) {
	c, err := customClient.NewCustomClient(mgr)
	if err != nil {
		return nil, err
	}
	return &SpireServerReconciler{
		ctrlClient:     c,
		ctx:            context.Background(),
		eventRecorder:  mgr.GetEventRecorderFor(utils.ZeroTrustWorkloadIdentityManagerSpireServerControllerName),
		log:            ctrl.Log.WithName(utils.ZeroTrustWorkloadIdentityManagerSpireServerControllerName),
		scheme:         mgr.GetScheme(),
		tlsProfileSpec: tlsProfileSpec,
	}, nil
}

func (r *SpireServerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, reconcileErr error) {
	r.log.Info(fmt.Sprintf("reconciling %s", utils.ZeroTrustWorkloadIdentityManagerSpireServerControllerName))
	var server v1alpha1.SpireServer
	if err := r.ctrlClient.Get(ctx, req.NamespacedName, &server); err != nil {
		if kerrors.IsNotFound(err) {
			r.log.Info("SpireServer resource not found. Ignoring since object must be deleted or not been created.")
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	statusAtGet := server.Status.DeepCopy()
	statusMgr := status.NewManager(r.ctrlClient)
	if hasSpireUpstream(&server) {
		statusMgr.AddCondition(UpstreamAgentAvailable, "UpstreamAgentNotReady", "Waiting for upstream agent reconciliation", metav1.ConditionFalse)
	}
	defer func() {
		if err := statusMgr.ApplyStatus(ctx, &server, statusAtGet, func() *v1alpha1.ConditionalStatus {
			return &server.Status.ConditionalStatus
		}); err != nil {
			r.log.Error(err, "failed to update status")
			reconcileErr = errors.Join(reconcileErr, err)
		}
	}()

	var ztwim v1alpha1.ZeroTrustWorkloadIdentityManager
	if err := r.ctrlClient.Get(ctx, types.NamespacedName{Name: "cluster"}, &ztwim); err != nil {
		if kerrors.IsNotFound(err) {
			r.log.Error(err, "failed to get ZeroTrustWorkloadIdentityManager")
			statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
				"Failed to retrieve ZeroTrustWorkloadIdentityManager from cluster",
				metav1.ConditionFalse)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	// Set ZTWIM as the owner of SpireServer only if needed
	if utils.NeedsOwnerReferenceUpdate(&server, &ztwim) {
		if err := controllerutil.SetControllerReference(&ztwim, &server, r.scheme); err != nil {
			r.log.Error(err, "failed to set controller reference on SpireServer")
			statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
				fmt.Sprintf("Failed to set owner reference on SpireServer: %v", err),
				metav1.ConditionFalse)
			return ctrl.Result{}, err
		}

		// Persist the owner reference to the cluster
		if err := r.ctrlClient.Update(ctx, &server); err != nil {
			r.log.Error(err, "failed to update SpireServer with owner reference")
			statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
				fmt.Sprintf("Failed to update SpireServer with owner reference: %v", err),
				metav1.ConditionFalse)
			return ctrl.Result{}, err
		}
	}

	// Handle create-only mode
	createOnlyMode := r.handleCreateOnlyMode(&server, statusMgr)

	// Validate configuration
	if err := r.validateConfiguration(ctx, &server, statusMgr, &ztwim); err != nil {
		return ctrl.Result{}, nil
	}

	// Perform TTL validation
	if err := r.handleTTLValidation(ctx, &server, statusMgr); err != nil {
		return ctrl.Result{}, nil
	}

	upstreamBundleHash, bundleReady, err := r.readUpstreamTrustBundle(ctx, &server, statusMgr)
	if err != nil || !bundleReady {
		return ctrl.Result{}, err
	}

	// Reconcile ServiceAccount
	if err := r.reconcileServiceAccount(ctx, &server, statusMgr, createOnlyMode); err != nil {
		return ctrl.Result{}, err
	}

	// Reconcile Services (spire-server and controller-manager)
	if err := r.reconcileService(ctx, &server, statusMgr, createOnlyMode); err != nil {
		return ctrl.Result{}, err
	}

	// Reconcile RBAC (spire-server, bundle, and controller-manager)
	if err := r.reconcileRBAC(ctx, &server, statusMgr, createOnlyMode); err != nil {
		return ctrl.Result{}, err
	}

	// Reconcile Webhook
	if err := r.reconcileWebhook(ctx, &server, statusMgr, createOnlyMode); err != nil {
		return ctrl.Result{}, err
	}

	// Reconcile the federation Route independently of downstream registration.
	if err := r.reconcileRoute(ctx, &server, statusMgr, &ztwim, createOnlyMode); err != nil {
		return ctrl.Result{}, err
	}

	// Reconcile downstream clusters: validate, create entries, prune orphans.
	effectiveServer, downstreamIssues, err := r.reconcileDownstreamClusters(ctx, &server, &ztwim, statusMgr, createOnlyMode)
	if err != nil {
		return ctrl.Result{}, err
	}

	// Reconcile ConfigMaps
	spireServerConfigMapHash, err := r.reconcileSpireServerConfigMap(ctx, effectiveServer, statusMgr, &ztwim, r.tlsProfileSpec, createOnlyMode)
	if err != nil {
		return ctrl.Result{}, err
	}

	// Reconcile Spire Controller Manager ConfigMap
	spireControllerManagerConfigMapHash, err := r.reconcileSpireControllerManagerConfigMap(ctx, &server, statusMgr, &ztwim, r.tlsProfileSpec, createOnlyMode)
	if err != nil {
		return ctrl.Result{}, err
	}

	// Reconcile Spire Bundle ConfigMap
	if err := r.reconcileSpireBundleConfigMap(ctx, &server, statusMgr, &ztwim); err != nil {
		return ctrl.Result{}, err
	}

	upstreamConfigHash, err := r.reconcileUpstreamAgentConfigMap(ctx, &server, &ztwim, createOnlyMode)
	if err != nil {
		statusMgr.AddCondition(UpstreamAgentAvailable, "UpstreamAgentNotReady", err.Error(), metav1.ConditionFalse)
		return ctrl.Result{}, err
	}

	// Reconcile StatefulSet
	if err := r.reconcileStatefulSet(ctx, effectiveServer, statusMgr, createOnlyMode, spireServerConfigMapHash, spireControllerManagerConfigMapHash, upstreamConfigHash, upstreamBundleHash); err != nil {
		return ctrl.Result{}, err
	}

	if !hasSpireUpstream(&server) {
		if err := r.cleanupUpstreamAgentConfigMap(ctx, &server, createOnlyMode); err != nil {
			statusMgr.AddCondition(UpstreamAgentAvailable, "UpstreamAgentNotReady", "Upstream agent cleanup failed", metav1.ConditionFalse)
			return ctrl.Result{}, err
		}
		if !createOnlyMode {
			statusMgr.RemoveCondition(UpstreamAgentAvailable)
		} else if apimeta.FindStatusCondition(server.Status.Conditions, UpstreamAgentAvailable) != nil {
			statusMgr.AddCondition(UpstreamAgentAvailable, "UpstreamAgentNotReady", "Upstream agent cleanup is deferred in create-only mode", metav1.ConditionFalse)
		}
	} else {
		expected := map[string]string{
			spireServerStatefulSetSpireServerConfigHashAnnotationKey:            spireServerConfigMapHash,
			spireServerStatefulSetSpireControllerManagerConfigHashAnnotationKey: spireControllerManagerConfigMapHash,
			upstreamAgentConfigHashAnnotation:                                   upstreamConfigHash,
			upstreamAgentBundleHashAnnotation:                                   upstreamBundleHash,
		}
		if err := r.reconcileUpstreamAgentAvailability(ctx, &server, statusMgr, expected); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Reconcile gRPC endpoint Route if configured
	if err := r.reconcileManagedGRPCRoute(ctx, &server, statusMgr, &ztwim, createOnlyMode); err != nil {
		return ctrl.Result{}, err
	}

	if err := r.reconcileNetworkPolicies(ctx, &server, createOnlyMode); err != nil {
		statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
			fmt.Sprintf("NetworkPolicy reconcile failed: %v", err),
			metav1.ConditionFalse)
		return ctrl.Result{}, err
	}

	// If any downstream cluster was excluded due to a missing or empty kubeconfig
	// Secret, requeue after a minute so the controller picks it up once the admin
	// creates it. Once the Secret exists and is mounted, SPIRE re-reads it on
	// every attestation attempt - no reconcile needed for credential rotation.
	for _, issue := range downstreamIssues {
		if issue.reason == "KubeConfigMissing" || issue.reason == "KubeConfigInvalid" {
			return ctrl.Result{RequeueAfter: time.Minute}, nil
		}
	}
	return ctrl.Result{}, nil
}

func (r *SpireServerReconciler) SetupWithManager(mgr ctrl.Manager) error {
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

	err := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.SpireServer{}, builder.WithPredicates(utils.GenerationOrOwnerReferenceChangedPredicate)).
		Named(utils.ZeroTrustWorkloadIdentityManagerSpireServerControllerName).
		Watches(&appsv1.StatefulSet{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.mapUpstreamPod), controllerManagedResourcePredicates).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.mapUpstreamSecret)).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&spiffev1alpha1.ClusterStaticEntry{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.ServiceAccount{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.ClusterRole{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.ClusterRoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.Role{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&admissionregistrationv1.ValidatingWebhookConfiguration{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&v1alpha1.ZeroTrustWorkloadIdentityManager{}, handler.EnqueueRequestsFromMapFunc(mapFunc), builder.WithPredicates(utils.ZTWIMSpecChangedPredicate)).
		Watches(&routev1.Route{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Watches(&networkingv1.NetworkPolicy{}, handler.EnqueueRequestsFromMapFunc(mapFunc), controllerManagedResourcePredicates).
		Complete(r)
	if err != nil {
		return err
	}
	return nil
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
		existingCondition := apimeta.FindStatusCondition(server.Status.Conditions, utils.CreateOnlyModeStatusType)
		if existingCondition != nil && existingCondition.Status == metav1.ConditionTrue {
			statusMgr.AddCondition(utils.CreateOnlyModeStatusType, utils.CreateOnlyModeDisabled,
				"Create-only mode is disabled",
				metav1.ConditionFalse)
		}
	}
	return createOnlyMode
}

// validateConfiguration validates the SpireServer configuration
func (r *SpireServerReconciler) validateConfiguration(_ context.Context, server *v1alpha1.SpireServer, statusMgr *status.Manager, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager) error {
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
	existingCondition := apimeta.FindStatusCondition(server.Status.Conditions, ConfigurationValid)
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

// needsUpdate returns true if StatefulSet needs to be updated
func needsUpdate(current, desired appsv1.StatefulSet) bool {
	if current.Spec.Template.Annotations[upstreamAgentBundleHashAnnotation] != desired.Spec.Template.Annotations[upstreamAgentBundleHashAnnotation] {
		return true
	}

	if current.Spec.Template.Annotations[upstreamAgentConfigHashAnnotation] != desired.Spec.Template.Annotations[upstreamAgentConfigHashAnnotation] {
		return true
	}
	if current.Spec.Template.Annotations[spireServerStatefulSetSpireServerConfigHashAnnotationKey] != desired.Spec.Template.Annotations[spireServerStatefulSetSpireServerConfigHashAnnotationKey] {
		return true
	} else if current.Spec.Template.Annotations[spireServerStatefulSetSpireControllerManagerConfigHashAnnotationKey] != desired.Spec.Template.Annotations[spireServerStatefulSetSpireControllerManagerConfigHashAnnotationKey] {
		return true
	}
	return utils.ResourceNeedsUpdate(&current, &desired)
}

// handleTTLValidation performs TTL validation and handles warnings, events, and status updates
func (r *SpireServerReconciler) handleTTLValidation(_ context.Context, server *v1alpha1.SpireServer, statusMgr *status.Manager) error {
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

// mapUpstreamSecret deliberately has no managed-label predicate: the referenced
// bootstrap Secret belongs to the administrator, in the operator namespace.
func (r *SpireServerReconciler) mapUpstreamSecret(ctx context.Context, obj client.Object) []reconcile.Request {
	if obj.GetNamespace() != utils.GetOperatorNamespace() {
		return nil
	}
	request := []reconcile.Request{{NamespacedName: types.NamespacedName{Name: "cluster"}}}
	var server v1alpha1.SpireServer
	if err := r.ctrlClient.Get(ctx, types.NamespacedName{Name: "cluster"}, &server); err != nil {
		if kerrors.IsNotFound(err) {
			return nil
		}
		r.log.Error(err, "failed to resolve upstream Secret reference")
		return request // retry through Reconcile rather than losing this event
	}
	if hasSpireUpstream(&server) && obj.GetName() == server.Spec.UpstreamAuthority.Spire.TrustBundleSecret {
		return request
	}
	return nil
}

func (r *SpireServerReconciler) readUpstreamTrustBundle(ctx context.Context, server *v1alpha1.SpireServer, statusMgr *status.Manager) (string, bool, error) {
	if !hasSpireUpstream(server) {
		return "", true, nil
	}
	name := server.Spec.UpstreamAuthority.Spire.TrustBundleSecret
	var secret corev1.Secret
	if err := r.ctrlClient.Get(ctx, types.NamespacedName{Name: name, Namespace: utils.GetOperatorNamespace()}, &secret); err != nil {
		if kerrors.IsNotFound(err) {
			statusMgr.AddCondition(UpstreamAgentAvailable, "TrustBundleMissing", fmt.Sprintf("Secret %s/%s not found", utils.GetOperatorNamespace(), name), metav1.ConditionFalse)
			return "", false, nil
		}
		statusMgr.AddCondition(UpstreamAgentAvailable, "UpstreamAgentNotReady", "Unable to read upstream trust bundle Secret", metav1.ConditionFalse)
		return "", false, err
	}
	bundle := secret.Data[upstreamAgentBundleKey]
	if len(bundle) == 0 {
		statusMgr.AddCondition(UpstreamAgentAvailable, "TrustBundleMissing", fmt.Sprintf("Secret %s must contain non-empty %s", name, upstreamAgentBundleKey), metav1.ConditionFalse)
		return "", false, nil
	}
	if err := validateUpstreamTrustBundle(bundle); err != nil {
		statusMgr.AddCondition(UpstreamAgentAvailable, "UpstreamAgentNotReady", fmt.Sprintf("Secret %s has an invalid %s: %v", name, upstreamAgentBundleKey, err), metav1.ConditionFalse)
		return "", false, nil
	}
	return generateConfigHash(bundle), true, nil
}

func (r *SpireServerReconciler) mapUpstreamPod(_ context.Context, obj client.Object) []reconcile.Request {
	owner := metav1.GetControllerOf(obj)
	if obj.GetNamespace() != utils.GetOperatorNamespace() || obj.GetName() != spireServerPodName || owner == nil || owner.Kind != "StatefulSet" || owner.Name != "spire-server" {
		return nil
	}
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: "cluster"}}}
}

// Availability describes the current sidecar, not end-to-end CA issuance.
// Rollout and hash checks exclude a ready container from an obsolete template.
func (r *SpireServerReconciler) reconcileUpstreamAgentAvailability(ctx context.Context, server *v1alpha1.SpireServer, statusMgr *status.Manager, expected map[string]string) error {
	statusMgr.AddCondition(UpstreamAgentAvailable, "UpstreamAgentNotReady", "Waiting for the current upstream agent pod to become ready", metav1.ConditionFalse)
	var sts appsv1.StatefulSet
	if err := r.ctrlClient.Get(ctx, types.NamespacedName{Name: "spire-server", Namespace: utils.GetOperatorNamespace()}, &sts); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(&sts, server) || sts.Status.ObservedGeneration < sts.Generation || sts.Status.UpdateRevision == "" {
		return nil
	}
	for key, value := range expected {
		if sts.Spec.Template.Annotations[key] != value {
			return nil
		}
	}
	var pod corev1.Pod
	if err := r.ctrlClient.Get(ctx, types.NamespacedName{Name: spireServerPodName, Namespace: utils.GetOperatorNamespace()}, &pod); err != nil {
		return client.IgnoreNotFound(err)
	}
	if pod.Name != spireServerPodName || pod.Namespace != utils.GetOperatorNamespace() || !metav1.IsControlledBy(&pod, &sts) || !pod.DeletionTimestamp.IsZero() || pod.Labels[appsv1.ControllerRevisionHashLabelKey] != sts.Status.UpdateRevision {
		return nil
	}
	for key, value := range expected {
		if pod.Annotations[key] != value {
			return nil
		}
	}
	sidecarPresent := false
	for _, container := range pod.Spec.Containers {
		if container.Name == upstreamAgentName {
			sidecarPresent = true
			break
		}
	}
	if !sidecarPresent {
		return nil
	}
	for _, container := range pod.Status.ContainerStatuses {
		if container.Name == upstreamAgentName && container.Ready && container.State.Running != nil {
			statusMgr.AddCondition(UpstreamAgentAvailable, "Ready", "Upstream agent sidecar is ready with the configured trust bundle", metav1.ConditionTrue)
			break
		}
	}
	return nil
}

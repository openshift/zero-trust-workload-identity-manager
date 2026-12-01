package zero_trust_workload_identity_manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"

	operatorv1 "github.com/operator-framework/api/pkg/operators/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierror "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"k8s.io/client-go/tools/record"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"sync"

	"github.com/go-logr/logr"

	reconcilers "reconciler.io/runtime/reconcilers"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	customClient "github.com/openshift/zero-trust-workload-identity-manager/pkg/client"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/status"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
)

const (
	// Condition types for ZTWIM
	OperandsAvailable = "OperandsAvailable"
	CreateOnlyMode    = "CreateOnlyMode"
)

// Operand state constants for structured state tracking
const (
	OperandStateNotFound         = "NotFound"
	OperandStateInitialReconcile = "InitialReconcile"
	OperandStateReconciling      = "Reconciling"
	OperandStateUnhealthy        = "Unhealthy"
)

// Operand status message constants
const (
	OperandMessageCRNotFound          = "CR not found"
	OperandMessageWaitingInitialRecon = "Waiting for initial reconciliation"
	OperandMessageReconciling         = "Reconciling"
)

// operandStateClassification represents whether an operand is progressing or failed
type operandStateClassification string

const (
	operandProgressing operandStateClassification = "progressing"
	operandFailed      operandStateClassification = "failed"
	operandReady       operandStateClassification = "ready"
)

// classifyOperandState determines whether an operand is progressing, failed, or ready
// based on structured state (Condition.Reason) with fallback to message substring matching
func classifyOperandState(operand v1alpha1.OperandStatus, readyCondition *metav1.Condition) operandStateClassification {
	if utils.StringToBool(operand.Ready) {
		return operandReady
	}

	// 1. Prefer reading from Condition.Reason if available
	if readyCondition != nil && readyCondition.Reason != "" {
		switch readyCondition.Reason {
		// Progressing states - map known reasons to progressing
		case v1alpha1.ReasonInProgress,
			OperandStateNotFound,
			OperandStateInitialReconcile,
			OperandStateReconciling:
			return operandProgressing
		// Failed states - map known failure reasons to failed
		case v1alpha1.ReasonFailed,
			OperandStateUnhealthy:
			return operandFailed
		// Ready state (should be caught above, but included for completeness)
		case v1alpha1.ReasonReady:
			return operandReady
		}
	}

	// 2. Check for known structured states in the Message field
	// These are set by the get*Status functions when CR is not found or reconciling
	switch operand.Message {
	// Progressing cases
	case OperandMessageCRNotFound, OperandMessageWaitingInitialRecon, OperandMessageReconciling:
		return operandProgressing
	}

	// 3. Compatibility fallback: substring matching for unstructured messages
	// If message contains progressing indicators, treat as progressing
	msg := operand.Message
	if contains(msg, "not found") || contains(msg, "initial") || contains(msg, "reconciling") || contains(msg, "progressing") {
		return operandProgressing
	}

	// 4. Default to failed for any other non-ready state
	return operandFailed
}

// contains performs case-insensitive substring match
func contains(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}

// ZeroTrustWorkloadIdentityManagerReconciler manages the ZeroTrustWorkloadIdentityManager singleton instance
// and aggregates status from all operand CRs by composing reconciler.io/runtime sub-reconcilers
// instead of a monolithic Reconcile method:
//
//	ResourceReconciler fetches the CR and requeues on lookup errors
//	├─ BeforeReconcile keeps the OLM OperatorCondition in sync when the
//	│                   singleton was deleted (best effort)
//	└─ Advice ManageStatus stashes the per-reconcile status manager and
//	   │                 applies collected conditions when the flow ends
//	   └─ Sequence
//	      ├─ AggregateOperands  collects operand statuses and records the
//	      │                    OperandsAvailable/Ready/CreateOnlyMode conditions
//	      └─ SyncOperatorCondition syncs the Upgradeable condition to OLM
//	                         (best effort - failures are logged only)
type ZeroTrustWorkloadIdentityManagerReconciler struct {
	ctrlClient            customClient.CustomCtrlClient
	client                client.Client
	ctx                   context.Context
	eventRecorder         record.EventRecorder
	log                   logr.Logger
	scheme                *runtime.Scheme
	operatorConditionName string

	composeOnce sync.Once
	composed    *reconcilers.ResourceReconciler[*v1alpha1.ZeroTrustWorkloadIdentityManager]
}

// +kubebuilder:rbac:groups=config.openshift.io,resources=apiservers,verbs=get;list;watch
// +kubebuilder:rbac:groups=operator.openshift.io,resources=zerotrustworkloadidentitymanagers,verbs=list;watch
// +kubebuilder:rbac:groups=operator.openshift.io,resources=zerotrustworkloadidentitymanagers,verbs=get;update,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=zerotrustworkloadidentitymanagers/status,verbs=update,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=zerotrustworkloadidentitymanagers/finalizers,verbs=update,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spiffecsidrivers,verbs=list;watch
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spiffecsidrivers,verbs=get;update;delete,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spiffecsidrivers/status,verbs=update,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spiffecsidrivers/finalizers,verbs=update,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spireagents,verbs=list;watch
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spireagents,verbs=get;update;delete,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spireagents/status,verbs=update,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spireagents/finalizers,verbs=update,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spireoidcdiscoveryproviders,verbs=list;watch
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spireoidcdiscoveryproviders,verbs=get;update;delete,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spireoidcdiscoveryproviders/status,verbs=update,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spireoidcdiscoveryproviders/finalizers,verbs=update,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spireservers,verbs=list;watch
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spireservers,verbs=get;update;delete,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spireservers/status,verbs=update,resourceNames=cluster
// +kubebuilder:rbac:groups=operator.openshift.io,resources=spireservers/finalizers,verbs=update,resourceNames=cluster
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,verbs=list;watch;create
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,verbs=get;update;delete,resourceNames=spire-server;spire-agent;spire-controller-manager
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterrolebindings,verbs=list;watch;create
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterrolebindings,verbs=get;update;delete,resourceNames=spire-server;spire-agent;spire-controller-manager
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles,verbs=list;watch;create
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles,verbs=get;update;delete,resourceNames=spire-bundle;spire-controller-manager-leader-election;spire-server-external-cert-reader;spire-oidc-external-cert-reader
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=rolebindings,verbs=list;watch;create
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=rolebindings,verbs=get;update;delete,resourceNames=spire-bundle;spire-controller-manager-leader-election;spire-server-external-cert-reader;spire-oidc-external-cert-reader;spire-csi-use-privileged-scc
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingwebhookconfigurations,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingwebhookconfigurations,verbs=update;delete,resourceNames=spire-controller-manager-webhook
// +kubebuilder:rbac:groups="",resources=services,verbs=list;watch;create
// +kubebuilder:rbac:groups="",resources=services,verbs=get;update;delete,resourceNames=spire-server;spire-controller-manager-webhook;spire-agent;spire-spiffe-oidc-discovery-provider
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=list;watch;create
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;update;delete,resourceNames=spire-server;spire-agent;spire-spiffe-csi-driver;spire-spiffe-oidc-discovery-provider
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=events,verbs=create;update;patch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=nodes/proxy,verbs=get
// +kubebuilder:rbac:groups="",resources=endpoints,verbs=get;list;watch
// +kubebuilder:rbac:groups=storage.k8s.io,resources=csidrivers,verbs=get;list;watch;create;update;delete
// +kubebuilder:rbac:groups=authentication.k8s.io,resources=tokenreviews,verbs=get;list;watch;create
// +kubebuilder:rbac:groups=spire.spiffe.io,resources=clusterfederatedtrustdomains,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=spire.spiffe.io,resources=clusterfederatedtrustdomains/finalizers,verbs=update
// +kubebuilder:rbac:groups=spire.spiffe.io,resources=clusterfederatedtrustdomains/status,verbs=get;patch;update
// +kubebuilder:rbac:groups=spire.spiffe.io,resources=clusterspiffeids,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=spire.spiffe.io,resources=clusterspiffeids/finalizers,verbs=update
// +kubebuilder:rbac:groups=spire.spiffe.io,resources=clusterspiffeids/status,verbs=get;patch;update
// +kubebuilder:rbac:groups=spire.spiffe.io,resources=clusterstaticentries,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=spire.spiffe.io,resources=clusterstaticentries/finalizers,verbs=update
// +kubebuilder:rbac:groups=spire.spiffe.io,resources=clusterstaticentries/status,verbs=get;patch;update
// +kubebuilder:rbac:groups=apps,resources=daemonsets,verbs=list;watch;create
// +kubebuilder:rbac:groups=apps,resources=daemonsets,verbs=get;update;delete,resourceNames=spire-agent;spire-spiffe-csi-driver
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=list;watch;create
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;update;delete,resourceNames=spire-spiffe-oidc-discovery-provider
// +kubebuilder:rbac:groups=apps,resources=statefulsets,verbs=list;watch;create
// +kubebuilder:rbac:groups=apps,resources=statefulsets,verbs=get;update;delete,resourceNames=spire-server
// +kubebuilder:rbac:groups=security.openshift.io,resources=securitycontextconstraints,verbs=list;watch;create
// +kubebuilder:rbac:groups=security.openshift.io,resources=securitycontextconstraints,verbs=get;update;delete,resourceNames=spire-agent
// +kubebuilder:rbac:groups=security.openshift.io,resources=securitycontextconstraints,verbs=use,resourceNames=privileged
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=route.openshift.io,resources=routes,verbs=list;watch;create
// +kubebuilder:rbac:groups=route.openshift.io,resources=routes,verbs=get;update;delete,resourceNames=spire-server-federation;spire-server-grpc;spire-oidc-discovery-provider
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch
// +kubebuilder:rbac:groups=route.openshift.io,resources=routes/custom-host,verbs=create;update
// +kubebuilder:rbac:groups=operators.coreos.com,resources=operatorconditions,verbs=get;list;watch
// +kubebuilder:rbac:groups=operators.coreos.com,resources=operatorconditions/status,verbs=update
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificaterequests,verbs=create;get;list;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=list;watch;create
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;update;delete,resourceNames=ztwim-sys-spire-server-ingress;ztwim-sys-spire-agent-ingress;ztwim-sys-spire-oidc-discovery-provider-ingress;ztwim-sys-spire-server-egress-allow-all;ztwim-sys-spire-agent-egress-allow-all;ztwim-sys-spire-server-federation-ingress

// New returns a new Reconciler instance.
func New(mgr ctrl.Manager) (*ZeroTrustWorkloadIdentityManagerReconciler, error) {
	c, err := customClient.NewCustomClient(mgr)
	if err != nil {
		return nil, err
	}
	operatorConditionName := os.Getenv("OPERATOR_CONDITION_NAME")
	if operatorConditionName == "" {
		return nil, errors.New("operator condition CR name is empty")
	}
	return &ZeroTrustWorkloadIdentityManagerReconciler{
		ctrlClient:            c,
		client:                c.GetClient(),
		ctx:                   context.Background(),
		eventRecorder:         mgr.GetEventRecorderFor(utils.ZeroTrustWorkloadIdentityManagerControllerName),
		log:                   ctrl.Log.WithName(utils.ZeroTrustWorkloadIdentityManagerControllerName),
		scheme:                mgr.GetScheme(),
		operatorConditionName: operatorConditionName,
	}, nil
}

// setCreateOnlyModeCondition sets the CreateOnlyMode condition on the main CR based on the environment variable
func setCreateOnlyModeCondition(statusMgr *status.Manager, existingConditions []metav1.Condition) {
	createOnlyMode := utils.IsInCreateOnlyMode()

	if createOnlyMode {
		statusMgr.AddCondition(CreateOnlyMode, utils.CreateOnlyModeEnabled,
			"Create-only mode is enabled: Updates are not reconciled to existing resources",
			metav1.ConditionTrue)
	} else {
		// Only set to False if we previously had it set to True (to show the transition)
		existingCondition := apimeta.FindStatusCondition(existingConditions, CreateOnlyMode)
		if existingCondition != nil && existingCondition.Status == metav1.ConditionTrue {
			statusMgr.AddCondition(CreateOnlyMode, utils.CreateOnlyModeDisabled,
				"Create-only mode is disabled",
				metav1.ConditionFalse)
		}
	}
}

// Reconcile ensures the ZeroTrustWorkloadIdentityManager 'cluster' instance exists
// and aggregates status from all managed operand CRs. The work is delegated to
// the composed reconciler.io/runtime tree.
func (r *ZeroTrustWorkloadIdentityManagerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	r.composeOnce.Do(func() { r.composed = r.newResourceReconciler() })
	return r.composed.Reconcile(ctx, req)
}

// newResourceReconciler composes the reconciler.io/runtime tree for the ZTWIM
// status aggregation lifecycle. See the
// ZeroTrustWorkloadIdentityManagerReconciler doc comment.
func (r *ZeroTrustWorkloadIdentityManagerReconciler) newResourceReconciler() *reconcilers.ResourceReconciler[*v1alpha1.ZeroTrustWorkloadIdentityManager] {
	return &reconcilers.ResourceReconciler[*v1alpha1.ZeroTrustWorkloadIdentityManager]{
		Name:   "ZeroTrustWorkloadIdentityManager",
		Type:   &v1alpha1.ZeroTrustWorkloadIdentityManager{},
		Config: reconcilers.Config{Client: r.client, Recorder: r.eventRecorder},
		// When the singleton is deleted, still sync the OperatorCondition for
		// OLM integration (best effort - don't fail reconciliation if it fails)
		BeforeReconcile: func(ctx context.Context, req reconcile.Request) (context.Context, reconcile.Result, error) {
			var config v1alpha1.ZeroTrustWorkloadIdentityManager
			if err := r.ctrlClient.Get(ctx, req.NamespacedName, &config); err != nil {
				if apierror.IsNotFound(err) {
					if err := r.updateOperatorCondition(ctx, utils.IsInCreateOnlyMode(), []v1alpha1.OperandStatus{}); err != nil {
						r.log.Error(err, "failed to update OperatorCondition, continuing (operator may be running outside OLM)")
					}
				}
			}
			return nil, reconcile.Result{}, nil
		},
		// status is persisted by the ManageStatus advice through the status
		// manager, keeping the conflict-aware status write path.
		SkipStatusUpdate: true,
		Reconciler: &reconcilers.Advice[*v1alpha1.ZeroTrustWorkloadIdentityManager]{
			Name: "ManageStatus",
			Before: func(ctx context.Context, config *v1alpha1.ZeroTrustWorkloadIdentityManager) (context.Context, reconcile.Result, error) {
				return status.StashManager(ctx, status.NewManager(r.ctrlClient), nil), reconcile.Result{}, nil
			},
			Reconciler: reconcilers.Sequence[*v1alpha1.ZeroTrustWorkloadIdentityManager]{
				&reconcilers.SyncReconciler[*v1alpha1.ZeroTrustWorkloadIdentityManager]{
					Name: "AggregateOperands",
					Sync: r.aggregateOperands,
				},
				&reconcilers.SyncReconciler[*v1alpha1.ZeroTrustWorkloadIdentityManager]{
					Name: "SyncOperatorCondition",
					Sync: func(ctx context.Context, config *v1alpha1.ZeroTrustWorkloadIdentityManager) error {
						// Update OperatorCondition for OLM integration (best effort - don't fail reconciliation if it fails)
						// Upgradeable condition is only set on OperatorCondition, not on ZTWIM CR
						if err := r.updateOperatorCondition(ctx, utils.IsInCreateOnlyMode(), config.Status.Operands); err != nil {
							r.log.Error(err, "failed to update OperatorCondition, continuing (operator may be running outside OLM)")
						}
						return nil
					},
				},
			},
			After: func(ctx context.Context, config *v1alpha1.ZeroTrustWorkloadIdentityManager, result reconcile.Result, err error) (reconcile.Result, error) {
				if applyErr := status.RetrieveManager(ctx).ApplyStatus(ctx, config, status.RetrieveStatusAtGet(ctx), func() *v1alpha1.ConditionalStatus {
					return &config.Status.ConditionalStatus
				}); applyErr != nil {
					r.log.Error(applyErr, "failed to update status")
				}
				return result, err
			},
		},
	}
}

// aggregateOperands collects status from all managed operand CRs, records the
// OperandsAvailable/Ready/CreateOnlyMode conditions on the ZTWIM CR and
// populates the aggregated operand status list.
func (r *ZeroTrustWorkloadIdentityManagerReconciler) aggregateOperands(ctx context.Context, config *v1alpha1.ZeroTrustWorkloadIdentityManager) error {
	statusMgr := status.RetrieveManager(ctx)

	// Aggregate status from all operand CRs
	result := r.aggregateOperandStatus(ctx)
	config.Status.Operands = result.operandStatuses

	// Set operands availability condition and manually control Ready condition
	if result.allReady {
		// All operands ready
		statusMgr.AddCondition(OperandsAvailable, v1alpha1.ReasonReady,
			"All operand CRs are ready",
			metav1.ConditionTrue)
		// Manually set Ready (don't let status manager auto-aggregate)
		statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonReady,
			"All components are ready",
			metav1.ConditionTrue)
	} else if result.notCreatedCount > 0 && result.failedCount == 0 {
		// Operands not created or still reconciling - use Progressing for both conditions
		var pendingOperands []string
		for _, operand := range result.operandStatuses {
			// Use structured state classification instead of exact string matching
			readyCondition := apimeta.FindStatusCondition(operand.Conditions, v1alpha1.Ready)
			classification := classifyOperandState(operand, readyCondition)

			if classification == operandProgressing {
				// Differentiate between not created vs reconciling based on message
				if operand.Message == OperandMessageCRNotFound {
					pendingOperands = append(pendingOperands, fmt.Sprintf("%s(not created)", operand.Kind))
				} else {
					pendingOperands = append(pendingOperands, fmt.Sprintf("%s(reconciling)", operand.Kind))
				}
			}
		}
		message := fmt.Sprintf("Waiting for operands: %v", pendingOperands)
		statusMgr.AddCondition(OperandsAvailable, v1alpha1.ReasonInProgress,
			message,
			metav1.ConditionFalse)
		// Manually set Ready with Progressing (waiting for user/reconciliation)
		statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonInProgress,
			message,
			metav1.ConditionFalse)
	} else {
		// Some operands are actually unhealthy - use Failed
		var unhealthyOperands []string
		for _, operand := range result.operandStatuses {
			// Use structured state classification instead of exact string matching
			readyCondition := apimeta.FindStatusCondition(operand.Conditions, v1alpha1.Ready)
			classification := classifyOperandState(operand, readyCondition)

			if classification == operandFailed {
				unhealthyOperands = append(unhealthyOperands, fmt.Sprintf("%s/%s", operand.Kind, operand.Name))
			}
		}
		// Always set conditions when we have unhealthy operands
		message := fmt.Sprintf("Some operands not ready: %v", unhealthyOperands)
		statusMgr.AddCondition(OperandsAvailable, v1alpha1.ReasonFailed,
			message,
			metav1.ConditionFalse)
		// Manually set Ready with Failed (actual failure)
		statusMgr.AddCondition(v1alpha1.Ready, v1alpha1.ReasonFailed,
			message,
			metav1.ConditionFalse)
	}

	// Set CreateOnlyMode condition based on environment variable (simpler than aggregating from operands)
	setCreateOnlyModeCondition(statusMgr, config.Status.ConditionalStatus.Conditions)

	// Check create-only mode from environment variable for logging and OLM update
	createOnlyModeEnabled := utils.IsInCreateOnlyMode()
	r.log.Info("Aggregated operand status", "allReady", result.allReady, "notCreated", result.notCreatedCount, "failed", result.failedCount, "createOnlyModeEnabled", createOnlyModeEnabled, "anyOperandExists", result.anyOperandExists)

	return nil
}

// operandAggregateState holds the aggregate state tracked across all operands
type operandAggregateState struct {
	allReady         bool
	notCreatedCount  int
	failedCount      int
	anyOperandExists bool
}

// operandAggregateResult holds the result of aggregating operand statuses
type operandAggregateResult struct {
	operandStatuses  []v1alpha1.OperandStatus
	allReady         bool
	notCreatedCount  int
	failedCount      int
	anyOperandExists bool
}

// processOperandStatus processes a single operand's status and updates aggregate state
func processOperandStatus(operand v1alpha1.OperandStatus, state *operandAggregateState) {
	// Check if operand exists
	if operand.Message != OperandMessageCRNotFound {
		state.anyOperandExists = true
	}

	// Check if operand is ready
	if !utils.StringToBool(operand.Ready) {
		state.allReady = false
		// Use structured state classification
		readyCondition := apimeta.FindStatusCondition(operand.Conditions, v1alpha1.Ready)
		classification := classifyOperandState(operand, readyCondition)
		if classification == operandProgressing {
			state.notCreatedCount++
		} else {
			state.failedCount++
		}
	}
}

// aggregateOperandStatus collects status from all managed operand CRs
func (r *ZeroTrustWorkloadIdentityManagerReconciler) aggregateOperandStatus(ctx context.Context) operandAggregateResult {
	// Initialize aggregate state
	state := &operandAggregateState{
		allReady: true,
	}

	// Collect status from all operands
	operandStatuses := []v1alpha1.OperandStatus{
		r.getSpireServerStatus(ctx),
		r.getSpireAgentStatus(ctx),
		r.getSpiffeCSIDriverStatus(ctx),
		r.getSpireOIDCDiscoveryProviderStatus(ctx),
	}

	// Process each operand status
	for _, operand := range operandStatuses {
		processOperandStatus(operand, state)
	}

	return operandAggregateResult{
		operandStatuses:  operandStatuses,
		allReady:         state.allReady,
		notCreatedCount:  state.notCreatedCount,
		failedCount:      state.failedCount,
		anyOperandExists: state.anyOperandExists,
	}
}

// operandStatusGetter defines the interface for types that have conditional status
type operandStatusGetter interface {
	client.Object
	GetConditionalStatus() v1alpha1.ConditionalStatus
}

// getOperandStatus is a generic helper that retrieves and summarizes operand status for any CR type
func getOperandStatus[T operandStatusGetter](ctx context.Context, r *ZeroTrustWorkloadIdentityManagerReconciler, kind string) v1alpha1.OperandStatus {
	var obj T
	// Since T is a pointer type, create a new instance of the underlying type
	objValue := reflect.New(reflect.TypeOf(obj).Elem()).Interface().(T)
	err := r.ctrlClient.Get(ctx, types.NamespacedName{Name: "cluster"}, objValue)

	operandStatus := v1alpha1.OperandStatus{
		Name: "cluster",
		Kind: kind,
	}

	if err != nil {
		if apierror.IsNotFound(err) {
			operandStatus.Ready = "false"
			operandStatus.Message = OperandMessageCRNotFound
			return operandStatus
		}
		operandStatus.Ready = "false"
		operandStatus.Message = fmt.Sprintf("Failed to get CR: %v", err)
		return operandStatus
	}

	// Get the conditions from the status
	conditionalStatus := objValue.GetConditionalStatus()
	conditions := conditionalStatus.Conditions

	// Check if operand has been reconciled (has at least one condition)
	if len(conditions) == 0 {
		operandStatus.Ready = "false"
		operandStatus.Message = OperandMessageWaitingInitialRecon
		return operandStatus
	}

	// Check if Ready condition exists and is True
	readyCondition := apimeta.FindStatusCondition(conditions, v1alpha1.Ready)
	if readyCondition != nil && readyCondition.Status == metav1.ConditionTrue {
		operandStatus.Ready = "true"
		operandStatus.Message = "Ready"
	} else {
		operandStatus.Ready = "false"
		if readyCondition != nil {
			operandStatus.Message = readyCondition.Message
		} else {
			operandStatus.Message = OperandMessageReconciling
		}
	}

	// Include only failed conditions (reduces clutter)
	operandStatus.Conditions = extractKeyConditions(conditions, utils.StringToBool(operandStatus.Ready))

	return operandStatus
}

// getSpireServerStatus retrieves and summarizes SpireServer status
func (r *ZeroTrustWorkloadIdentityManagerReconciler) getSpireServerStatus(ctx context.Context) v1alpha1.OperandStatus {
	return getOperandStatus[*v1alpha1.SpireServer](ctx, r, "SpireServer")
}

// getSpireAgentStatus retrieves and summarizes SpireAgent status
func (r *ZeroTrustWorkloadIdentityManagerReconciler) getSpireAgentStatus(ctx context.Context) v1alpha1.OperandStatus {
	return getOperandStatus[*v1alpha1.SpireAgent](ctx, r, "SpireAgent")
}

// getSpiffeCSIDriverStatus retrieves and summarizes SpiffeCSIDriver status
func (r *ZeroTrustWorkloadIdentityManagerReconciler) getSpiffeCSIDriverStatus(ctx context.Context) v1alpha1.OperandStatus {
	return getOperandStatus[*v1alpha1.SpiffeCSIDriver](ctx, r, "SpiffeCSIDriver")
}

// getSpireOIDCDiscoveryProviderStatus retrieves and summarizes SpireOIDCDiscoveryProvider status
func (r *ZeroTrustWorkloadIdentityManagerReconciler) getSpireOIDCDiscoveryProviderStatus(ctx context.Context) v1alpha1.OperandStatus {
	return getOperandStatus[*v1alpha1.SpireOIDCDiscoveryProvider](ctx, r, "SpireOIDCDiscoveryProvider")
}

// extractKeyConditions extracts key conditions from operand status
// Includes CreateOnlyMode condition when enabled (for visibility on operand status)
// When operand is not ready, also includes Ready condition and other failed conditions
func extractKeyConditions(conditions []metav1.Condition, isReady bool) []metav1.Condition {
	keyConditions := []metav1.Condition{}

	// Include CreateOnlyMode condition only when enabled (for visibility)
	// ZTWIM now checks the environment variable directly instead of aggregating from operands
	createOnlyCondition := apimeta.FindStatusCondition(conditions, utils.CreateOnlyModeStatusType)
	if createOnlyCondition != nil && createOnlyCondition.Status == metav1.ConditionTrue {
		keyConditions = append(keyConditions, *createOnlyCondition)
	}

	// If operand is ready, return only the CreateOnlyMode condition if present (reduces clutter)
	if isReady {
		return keyConditions
	}

	// If operand is not ready, include the Ready condition for structured state classification
	readyCondition := apimeta.FindStatusCondition(conditions, v1alpha1.Ready)
	if readyCondition != nil {
		keyConditions = append(keyConditions, *readyCondition)
	}

	// Also include other failed conditions to show what's wrong
	for _, cond := range conditions {
		// Skip conditions we've already checked
		if cond.Type == v1alpha1.Ready || cond.Type == utils.CreateOnlyModeStatusType {
			continue
		}

		// Include any Failed conditions to show what's wrong
		if cond.Status == metav1.ConditionFalse {
			keyConditions = append(keyConditions, cond)
		}
	}

	return keyConditions
}

// recreateClusterInstance recreates the cluster instance if it was deleted
func (r *ZeroTrustWorkloadIdentityManagerReconciler) recreateClusterInstance(ctx context.Context, name string) (ctrl.Result, error) {
	r.log.Info("Recreating ZeroTrustWorkloadIdentityManager 'cluster' as it was deleted")
	newConfig := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
		},
	}
	if err := r.ctrlClient.Create(ctx, newConfig); err != nil {
		r.log.Error(err, "failed to recreate ZeroTrustWorkloadIdentityManager 'cluster'")
		return ctrl.Result{}, err
	}
	return ctrl.Result{Requeue: true}, nil
}

// operandStatusChangedPredicate only triggers reconciliation when operand status changes
// This prevents unnecessary reconciliations when only spec changes
var operandStatusChangedPredicate = predicate.Funcs{
	CreateFunc: func(e event.CreateEvent) bool {
		// Always reconcile on create
		return true
	},
	UpdateFunc: func(e event.UpdateEvent) bool {
		// Only reconcile if status changed
		oldObj, okOld := e.ObjectOld.(interface{ GetStatus() interface{} })
		newObj, okNew := e.ObjectNew.(interface{ GetStatus() interface{} })

		if !okOld || !okNew {
			// If we can't get status, reconcile to be safe
			return true
		}

		return !equality.Semantic.DeepEqual(oldObj.GetStatus(), newObj.GetStatus())
	},
	DeleteFunc: func(e event.DeleteEvent) bool {
		// Always reconcile on delete
		return true
	},
	GenericFunc: func(e event.GenericEvent) bool {
		return false
	},
}

// updateOperatorCondition syncs the Upgradeable condition to the OperatorCondition resource for OLM
// The Upgradeable condition is only set on OperatorCondition, not on the ZTWIM CR
func (r *ZeroTrustWorkloadIdentityManagerReconciler) updateOperatorCondition(ctx context.Context, anyCreateOnlyModeEnabled bool, operandStatuses []v1alpha1.OperandStatus) error {
	// Find the OperatorCondition resource created by OLM
	operatorCondition, err := r.findOperatorCondition(ctx)
	if err != nil {
		return fmt.Errorf("failed to find OperatorCondition: %w", err)
	}

	if operatorCondition == nil {
		// OperatorCondition not found (likely running outside OLM)
		r.log.V(1).Info("OperatorCondition not found, skipping update (operator may be running outside OLM)")
		return nil
	}

	upgradeableStatus := metav1.ConditionTrue
	upgradeableReason := v1alpha1.ReasonReady
	upgradeableMessage := "Operator is Upgradeable"

	if anyCreateOnlyModeEnabled {
		// CreateOnlyMode prevents updates - not safe to upgrade
		upgradeableStatus = metav1.ConditionFalse
		upgradeableReason = v1alpha1.ReasonOperandsNotReady
		upgradeableMessage = "Not safe to upgrade - create-only mode is enabled on one or more operands"
	} else {
		// Check if any operands exist but are not ready
		// CRs that don't exist (CR not found) are OK for upgrade
		var notReadyOperands []string
		for _, operand := range operandStatuses {
			// Only count operands that exist but are not ready
			// If operand exists (not CR not found) and is not ready, it blocks upgrade
			if !utils.StringToBool(operand.Ready) && operand.Message != OperandMessageCRNotFound {
				notReadyOperands = append(notReadyOperands, fmt.Sprintf("%s", operand.Kind))
			}
		}

		if len(notReadyOperands) > 0 {
			// Some operands exist but are not ready - not safe to upgrade
			upgradeableStatus = metav1.ConditionFalse
			upgradeableReason = v1alpha1.ReasonOperandsNotReady
			upgradeableMessage = fmt.Sprintf("Not safe to upgrade - existing operands are not ready: %v", notReadyOperands)
		}
	}

	// Update the OperatorCondition with the Upgradeable status
	condition := metav1.Condition{
		Type:               v1alpha1.Upgradeable,
		Status:             upgradeableStatus,
		Reason:             upgradeableReason,
		Message:            upgradeableMessage,
		LastTransitionTime: metav1.Now(),
		ObservedGeneration: operatorCondition.Generation,
	}

	apimeta.SetStatusCondition(&operatorCondition.Status.Conditions, condition)

	// Update the OperatorCondition status using the status subresource
	if err = r.ctrlClient.StatusUpdateWithRetry(ctx, operatorCondition); err != nil {
		return fmt.Errorf("failed to update OperatorCondition status: %w", err)
	}

	r.log.Info("Successfully updated OperatorCondition", "name", operatorCondition.Name, "upgradeable", upgradeableStatus)
	return nil
}

// findOperatorCondition finds the OperatorCondition resource created by OLM
func (r *ZeroTrustWorkloadIdentityManagerReconciler) findOperatorCondition(ctx context.Context) (*operatorv1.OperatorCondition, error) {
	if r.operatorConditionName != "" {
		operatorCondition := &operatorv1.OperatorCondition{}
		err := r.ctrlClient.Get(ctx, types.NamespacedName{
			Name:      r.operatorConditionName,
			Namespace: utils.OperatorNamespace,
		}, operatorCondition)

		if err == nil {
			r.log.V(1).Info("Found OperatorCondition", "name", r.operatorConditionName)
			return operatorCondition, nil
		}

		if !apierror.IsNotFound(err) {
			return nil, fmt.Errorf("failed to get OperatorCondition %s: %w", r.operatorConditionName, err)
		}
		// Not found with the cached name
		r.log.Info("OperatorCondition not found", "name", r.operatorConditionName)
	}

	// OperatorCondition not found (likely running outside OLM)
	r.log.V(1).Error(errors.New("OperatorCondition not found"), "operator may be running outside OLM")
	return nil, errors.New("OperatorCondition not found")
}

// SetupWithManager sets up the controller with the Manager. The controller is
// wired with the controller-runtime builder directly (instead of the
// ResourceReconciler's own SetupWithManager) so the primary watch and the
// operand watches keep their predicates and controller name.
func (r *ZeroTrustWorkloadIdentityManagerReconciler) SetupWithManager(mgr ctrl.Manager) error {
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

	// Always enqueue the "cluster" CR for reconciliation when any operand status changes
	mapFunc := func(ctx context.Context, _ client.Object) []reconcile.Request {
		return []reconcile.Request{
			{
				NamespacedName: types.NamespacedName{
					Name: "cluster",
				},
			},
		}
	}

	// Watch ZTWIM CR and all operand CRs to aggregate their status
	// Reconcile on operand creation and status changes
	bldr := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.ZeroTrustWorkloadIdentityManager{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named(utils.ZeroTrustWorkloadIdentityManagerControllerName).
		Watches(&operatorv1.OperatorCondition{}, handler.EnqueueRequestsFromMapFunc(mapFunc), builder.WithPredicates(operandStatusChangedPredicate)).
		Watches(&v1alpha1.SpireServer{}, handler.EnqueueRequestsFromMapFunc(mapFunc), builder.WithPredicates(operandStatusChangedPredicate)).
		Watches(&v1alpha1.SpireAgent{}, handler.EnqueueRequestsFromMapFunc(mapFunc), builder.WithPredicates(operandStatusChangedPredicate)).
		Watches(&v1alpha1.SpiffeCSIDriver{}, handler.EnqueueRequestsFromMapFunc(mapFunc), builder.WithPredicates(operandStatusChangedPredicate)).
		Watches(&v1alpha1.SpireOIDCDiscoveryProvider{}, handler.EnqueueRequestsFromMapFunc(mapFunc), builder.WithPredicates(operandStatusChangedPredicate))

	if err := rr.Reconciler.SetupWithManager(ctx, mgr, bldr); err != nil {
		return err
	}
	_, err := bldr.Build(rr)
	return err
}

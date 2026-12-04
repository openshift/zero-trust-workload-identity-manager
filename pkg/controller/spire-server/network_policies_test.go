package spire_server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	routev1 "github.com/openshift/api/route/v1"
	securityv1 "github.com/openshift/api/security/v1"
	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/client/fakes"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

func newNetworkPolicyTestReconciler(t *testing.T, fakeClient *fakes.FakeCustomCtrlClient) *SpireServerReconciler {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme v1alpha1: %v", err)
	}
	if err := networkingv1.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme networkingv1: %v", err)
	}
	return &SpireServerReconciler{
		ctrlClient:    fakeClient,
		ctx:           context.Background(),
		log:           logr.Discard(),
		scheme:        scheme,
		eventRecorder: record.NewFakeRecorder(100),
	}
}

func TestReconcileNetworkPolicies_ManagedDisabled(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")

	fc := &fakes.FakeCustomCtrlClient{}
	reconciler := newNetworkPolicyTestReconciler(t, fc)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "uid-1"},
		Spec: v1alpha1.SpireServerSpec{
			ManagedNetworkPolicy: "false",
		},
		Status: v1alpha1.SpireServerStatus{
			NetworkPolicy: &v1alpha1.NetworkPolicyStatus{
				ManagementState:     v1alpha1.NetworkPolicyManagementManaged,
				LastAppliedPolicies: []v1alpha1.AppliedNetworkPolicy{{Name: "prior-policy", LastAppliedTime: metav1.Unix(10, 0)}},
			},
		},
	}

	if err := reconciler.reconcileNetworkPolicies(context.Background(), server, false); err != nil {
		t.Fatalf("reconcileNetworkPolicies: %v", err)
	}
	if fc.CreateCallCount() != 0 {
		t.Fatalf("expected no NetworkPolicy create, got %d", fc.CreateCallCount())
	}
	if server.Status.NetworkPolicy == nil || server.Status.NetworkPolicy.ManagementState != v1alpha1.NetworkPolicyManagementUnmanaged {
		t.Fatalf("expected unmanaged network policy status, got %+v", server.Status.NetworkPolicy)
	}
	if len(server.Status.NetworkPolicy.LastAppliedPolicies) != 1 || server.Status.NetworkPolicy.LastAppliedPolicies[0].Name != "prior-policy" {
		t.Fatalf("expected prior lastAppliedPolicies kept, got %+v", server.Status.NetworkPolicy.LastAppliedPolicies)
	}
}

func TestReconcileNetworkPolicies_CreateFailureKeepsPriorApplied(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")

	fc := &fakes.FakeCustomCtrlClient{}
	fc.GetReturns(kerrors.NewNotFound(schema.GroupResource{Resource: "networkpolicies"}, "np"))
	fc.CreateReturns(fmt.Errorf("quota exceeded"))
	reconciler := newNetworkPolicyTestReconciler(t, fc)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "uid-1"},
		Spec:       v1alpha1.SpireServerSpec{ManagedNetworkPolicy: "true"},
		Status: v1alpha1.SpireServerStatus{
			NetworkPolicy: &v1alpha1.NetworkPolicyStatus{
				LastAppliedPolicies: []v1alpha1.AppliedNetworkPolicy{{Name: "prior-policy", LastAppliedTime: metav1.Unix(10, 0)}},
			},
		},
	}
	if err := reconciler.reconcileNetworkPolicies(context.Background(), server, false); err == nil {
		t.Fatal("expected create failure")
	}
	got := server.Status.NetworkPolicy
	if got == nil || got.ManagementState != v1alpha1.NetworkPolicyManagementManaged || len(got.LastAppliedPolicies) != 1 || got.LastAppliedPolicies[0].Name != "prior-policy" {
		t.Fatalf("expected prior lastAppliedPolicies kept on failure, got %+v", got)
	}
}

func TestReconcileNetworkPolicies_CreatesBaselinePolicies(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")

	fc := &fakes.FakeCustomCtrlClient{}
	fc.GetReturns(kerrors.NewNotFound(schema.GroupResource{Resource: "networkpolicies"}, "np"))
	fc.CreateReturns(nil)
	reconciler := newNetworkPolicyTestReconciler(t, fc)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "uid-1"},
		Spec:       v1alpha1.SpireServerSpec{ManagedNetworkPolicy: "true"},
	}

	if err := reconciler.reconcileNetworkPolicies(context.Background(), server, false); err != nil {
		t.Fatalf("reconcileNetworkPolicies: %v", err)
	}
	if fc.CreateCallCount() != len(spireServerBaselineNetworkPolicyAssets) {
		t.Fatalf("expected %d creates, got %d", len(spireServerBaselineNetworkPolicyAssets), fc.CreateCallCount())
	}
	if server.Status.NetworkPolicy == nil || len(server.Status.NetworkPolicy.LastAppliedPolicies) != len(spireServerBaselineNetworkPolicyAssets) {
		t.Fatalf("unexpected applied policies: %+v", server.Status.NetworkPolicy)
	}
}

func staleServerIngressNetworkPolicy(server *v1alpha1.SpireServer) *networkingv1.NetworkPolicy {
	desired := networkPolicyFromAsset(spireServerBaselineNetworkPolicyAssets[0], server.Spec.Labels)
	stale := desired.DeepCopy()
	stale.ResourceVersion = "42"
	stale.CreationTimestamp = metav1.Unix(50, 0)
	delete(stale.Labels, "app.kubernetes.io/managed-by")
	return stale
}

func currentServerBaselineNetworkPolicy(t *testing.T, reconciler *SpireServerReconciler, server *v1alpha1.SpireServer, assetIndex int) *networkingv1.NetworkPolicy {
	t.Helper()
	desired := networkPolicyFromAsset(spireServerBaselineNetworkPolicyAssets[assetIndex], server.Spec.Labels)
	existing := desired.DeepCopy()
	existing.ResourceVersion = "99"
	existing.CreationTimestamp = metav1.Unix(int64(90+assetIndex), 0)
	if err := controllerutil.SetControllerReference(server, existing, reconciler.scheme); err != nil {
		t.Fatalf("SetControllerReference: %v", err)
	}
	return existing
}

func TestReconcileNetworkPolicies_UpdatesStalePolicy(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")

	server := &v1alpha1.SpireServer{
		TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SpireServer"},
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "uid-1"},
		Spec:       v1alpha1.SpireServerSpec{ManagedNetworkPolicy: "true"},
	}
	stale := staleServerIngressNetworkPolicy(server)

	fc := &fakes.FakeCustomCtrlClient{}
	fc.UpdateReturns(nil)

	reconciler := newNetworkPolicyTestReconciler(t, fc)
	ingressName := networkPolicyFromAsset(spireServerBaselineNetworkPolicyAssets[0], server.Spec.Labels).Name
	egressDesired := networkPolicyFromAsset(spireServerBaselineNetworkPolicyAssets[1], server.Spec.Labels)
	egressCurrent := egressDesired.DeepCopy()
	egressCurrent.ResourceVersion = "99"
	if err := controllerutil.SetControllerReference(server, egressCurrent, reconciler.scheme); err != nil {
		t.Fatalf("SetControllerReference: %v", err)
	}
	fc.GetStub = func(_ context.Context, key client.ObjectKey, obj client.Object) error {
		np, ok := obj.(*networkingv1.NetworkPolicy)
		if !ok {
			return fmt.Errorf("unexpected type %T", obj)
		}
		switch key.Name {
		case ingressName:
			*np = *stale
			return nil
		case egressCurrent.Name:
			*np = *egressCurrent
			return nil
		default:
			return kerrors.NewNotFound(schema.GroupResource{Resource: "networkpolicies"}, key.Name)
		}
	}

	if err := reconciler.reconcileNetworkPolicies(context.Background(), server, false); err != nil {
		t.Fatalf("reconcileNetworkPolicies: %v", err)
	}
	if fc.UpdateCallCount() != 1 {
		t.Fatalf("expected 1 update, got %d", fc.UpdateCallCount())
	}
}

func TestReconcileNetworkPolicies_RepairsMissingOwnerReference(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "uid-server"},
		Spec:       v1alpha1.SpireServerSpec{ManagedNetworkPolicy: "true"},
	}
	desired := networkPolicyFromAsset(spireServerBaselineNetworkPolicyAssets[0], server.Spec.Labels)
	existing := desired.DeepCopy()
	existing.ResourceVersion = "7"
	existing.OwnerReferences = nil

	fc := &fakes.FakeCustomCtrlClient{}
	fc.GetStub = func(_ context.Context, key client.ObjectKey, obj client.Object) error {
		np, ok := obj.(*networkingv1.NetworkPolicy)
		if !ok {
			return fmt.Errorf("unexpected type %T", obj)
		}
		if key.Name != desired.Name {
			return kerrors.NewNotFound(schema.GroupResource{Resource: "networkpolicies"}, key.Name)
		}
		*np = *existing
		return nil
	}
	fc.UpdateReturns(nil)

	reconciler := newNetworkPolicyTestReconciler(t, fc)
	if err := reconciler.reconcileNetworkPolicies(context.Background(), server, false); err != nil {
		t.Fatalf("reconcileNetworkPolicies: %v", err)
	}
	if fc.UpdateCallCount() != 1 {
		t.Fatalf("expected 1 update to repair owner reference, got %d", fc.UpdateCallCount())
	}
}

func TestReconcileNetworkPolicies_CreateOnlySkipsDrift(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "uid-1"},
		Spec:       v1alpha1.SpireServerSpec{ManagedNetworkPolicy: "true"},
	}
	stale := staleServerIngressNetworkPolicy(server)

	fc := &fakes.FakeCustomCtrlClient{}
	reconciler := newNetworkPolicyTestReconciler(t, fc)
	ingressName := networkPolicyFromAsset(spireServerBaselineNetworkPolicyAssets[0], server.Spec.Labels).Name
	egressCurrent := currentServerBaselineNetworkPolicy(t, reconciler, server, 1)
	fc.GetStub = func(_ context.Context, key client.ObjectKey, obj client.Object) error {
		np, ok := obj.(*networkingv1.NetworkPolicy)
		if !ok {
			return fmt.Errorf("unexpected type %T", obj)
		}
		switch key.Name {
		case ingressName:
			*np = *stale
			return nil
		case egressCurrent.Name:
			*np = *egressCurrent
			return nil
		default:
			return kerrors.NewNotFound(schema.GroupResource{Resource: "networkpolicies"}, key.Name)
		}
	}

	if err := reconciler.reconcileNetworkPolicies(context.Background(), server, true); err != nil {
		t.Fatalf("reconcileNetworkPolicies: %v", err)
	}
	if fc.UpdateCallCount() != 0 {
		t.Fatalf("expected no update in create-only mode, got %d", fc.UpdateCallCount())
	}
	names := map[string]metav1.Time{}
	for _, policy := range server.Status.NetworkPolicy.LastAppliedPolicies {
		names[policy.Name] = policy.LastAppliedTime
	}
	if !names[stale.Name].Time.Equal(stale.CreationTimestamp.Time) {
		t.Fatalf("create-only existing ingress must record creationTimestamp, got %+v", server.Status.NetworkPolicy.LastAppliedPolicies)
	}
	if !names[egressCurrent.Name].Time.Equal(egressCurrent.CreationTimestamp.Time) {
		t.Fatalf("create-only existing egress must record creationTimestamp, got %+v", server.Status.NetworkPolicy.LastAppliedPolicies)
	}
}

func TestReconcileNetworkPolicies_CreateOnlyPreservesPriorLastApplied(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "uid-1"},
		Spec:       v1alpha1.SpireServerSpec{ManagedNetworkPolicy: "true"},
		Status: v1alpha1.SpireServerStatus{
			NetworkPolicy: &v1alpha1.NetworkPolicyStatus{
				ManagementState:     v1alpha1.NetworkPolicyManagementManaged,
				LastAppliedPolicies: []v1alpha1.AppliedNetworkPolicy{{Name: "prior-policy", LastAppliedTime: metav1.Unix(10, 0)}},
			},
		},
	}
	stale := staleServerIngressNetworkPolicy(server)

	fc := &fakes.FakeCustomCtrlClient{}
	reconciler := newNetworkPolicyTestReconciler(t, fc)
	ingressName := networkPolicyFromAsset(spireServerBaselineNetworkPolicyAssets[0], server.Spec.Labels).Name
	egressCurrent := currentServerBaselineNetworkPolicy(t, reconciler, server, 1)
	fc.GetStub = func(_ context.Context, key client.ObjectKey, obj client.Object) error {
		np, ok := obj.(*networkingv1.NetworkPolicy)
		if !ok {
			return fmt.Errorf("unexpected type %T", obj)
		}
		switch key.Name {
		case ingressName:
			*np = *stale
			return nil
		case egressCurrent.Name:
			*np = *egressCurrent
			return nil
		default:
			return kerrors.NewNotFound(schema.GroupResource{Resource: "networkpolicies"}, key.Name)
		}
	}

	if err := reconciler.reconcileNetworkPolicies(context.Background(), server, true); err != nil {
		t.Fatalf("reconcileNetworkPolicies: %v", err)
	}
	names := map[string]metav1.Time{}
	for _, policy := range server.Status.NetworkPolicy.LastAppliedPolicies {
		names[policy.Name] = policy.LastAppliedTime
	}
	if !names["prior-policy"].Time.Equal(metav1.Unix(10, 0).Time) {
		t.Fatalf("expected prior lastApplied preserved, got %+v", server.Status.NetworkPolicy.LastAppliedPolicies)
	}
	if !names[stale.Name].Time.Equal(stale.CreationTimestamp.Time) {
		t.Fatalf("expected existing ingress recorded with creationTimestamp, got %+v", server.Status.NetworkPolicy.LastAppliedPolicies)
	}
	if !names[egressCurrent.Name].Time.Equal(egressCurrent.CreationTimestamp.Time) {
		t.Fatalf("expected existing egress recorded with creationTimestamp, got %+v", server.Status.NetworkPolicy.LastAppliedPolicies)
	}
}

func TestReconcileNetworkPolicies_UpToDateRecordsCreationTimestamp(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")

	server := &v1alpha1.SpireServer{
		TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SpireServer"},
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "uid-1"},
		Spec:       v1alpha1.SpireServerSpec{ManagedNetworkPolicy: "true"},
	}
	fc := &fakes.FakeCustomCtrlClient{}
	reconciler := newNetworkPolicyTestReconciler(t, fc)
	ingressCurrent := currentServerBaselineNetworkPolicy(t, reconciler, server, 0)
	egressCurrent := currentServerBaselineNetworkPolicy(t, reconciler, server, 1)
	fc.GetStub = func(_ context.Context, key client.ObjectKey, obj client.Object) error {
		np, ok := obj.(*networkingv1.NetworkPolicy)
		if !ok {
			return fmt.Errorf("unexpected type %T", obj)
		}
		switch key.Name {
		case ingressCurrent.Name:
			*np = *ingressCurrent
			return nil
		case egressCurrent.Name:
			*np = *egressCurrent
			return nil
		default:
			return kerrors.NewNotFound(schema.GroupResource{Resource: "networkpolicies"}, key.Name)
		}
	}

	if err := reconciler.reconcileNetworkPolicies(context.Background(), server, false); err != nil {
		t.Fatalf("reconcileNetworkPolicies: %v", err)
	}
	if fc.UpdateCallCount() != 0 {
		t.Fatalf("expected no update, got %d", fc.UpdateCallCount())
	}
	names := map[string]metav1.Time{}
	for _, policy := range server.Status.NetworkPolicy.LastAppliedPolicies {
		names[policy.Name] = policy.LastAppliedTime
	}
	if !names[ingressCurrent.Name].Time.Equal(ingressCurrent.CreationTimestamp.Time) {
		t.Fatalf("up-to-date ingress must record creationTimestamp, got %+v", server.Status.NetworkPolicy.LastAppliedPolicies)
	}
	if !names[egressCurrent.Name].Time.Equal(egressCurrent.CreationTimestamp.Time) {
		t.Fatalf("up-to-date egress must record creationTimestamp, got %+v", server.Status.NetworkPolicy.LastAppliedPolicies)
	}
}

func TestReconcileNetworkPolicies_PostgresUsesAllowAllEgressOnly(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")

	fc := &fakes.FakeCustomCtrlClient{}
	fc.GetReturns(kerrors.NewNotFound(schema.GroupResource{Resource: "networkpolicies"}, "np"))
	fc.CreateReturns(nil)
	reconciler := newNetworkPolicyTestReconciler(t, fc)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "uid-1"},
		Spec: v1alpha1.SpireServerSpec{
			ManagedNetworkPolicy: "true",
			Datastore:            v1alpha1.DataStore{DatabaseType: "postgres"},
		},
	}

	if err := reconciler.reconcileNetworkPolicies(context.Background(), server, false); err != nil {
		t.Fatalf("reconcileNetworkPolicies: %v", err)
	}
	if fc.CreateCallCount() != len(spireServerBaselineNetworkPolicyAssets) {
		t.Fatalf("expected %d creates, got %d", len(spireServerBaselineNetworkPolicyAssets), fc.CreateCallCount())
	}
}

func TestFederationIngressNetworkPolicy_RouterPeerSelector(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")
	np := networkPolicyFromAsset(utils.SpireServerNetworkPolicyFederationIngressAssetName, nil)
	for _, rule := range np.Spec.Ingress {
		for _, peer := range rule.From {
			if peer.NamespaceSelector != nil &&
				peer.NamespaceSelector.MatchLabels["policy-group.network.openshift.io/ingress"] == "" {
				return
			}
		}
	}
	t.Fatal("expected federation ingress NP to allow from policy-group.network.openshift.io/ingress")
}

func TestServerIngressNetworkPolicy_ManagedRouteRouterPeer(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")
	np := networkPolicyFromAsset(spireServerBaselineNetworkPolicyAssets[0], nil)
	for _, rule := range np.Spec.Ingress {
		hasRouter := false
		hasGRPC := false
		for _, peer := range rule.From {
			if peer.NamespaceSelector != nil &&
				peer.NamespaceSelector.MatchLabels["policy-group.network.openshift.io/ingress"] == "" {
				hasRouter = true
			}
		}
		for _, port := range rule.Ports {
			if port.Port != nil && port.Port.IntValue() == 8081 {
				hasGRPC = true
			}
		}
		if hasRouter && hasGRPC {
			return
		}
	}
	t.Fatal("expected spire-server ingress NP to allow router → gRPC :8081 for managedRoute")
}

func TestReconcileNetworkPolicies_FederationCreateOnlySkipsDelete(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")

	federationNP := networkPolicyFromAsset(utils.SpireServerNetworkPolicyFederationIngressAssetName, nil)
	baselineIngress := networkPolicyFromAsset(spireServerBaselineNetworkPolicyAssets[0], nil)
	baselineEgress := networkPolicyFromAsset(spireServerBaselineNetworkPolicyAssets[1], nil)

	fc := &fakes.FakeCustomCtrlClient{}
	fc.GetStub = func(_ context.Context, key client.ObjectKey, obj client.Object) error {
		np, ok := obj.(*networkingv1.NetworkPolicy)
		if !ok {
			return fmt.Errorf("unexpected type %T", obj)
		}
		switch key.Name {
		case baselineIngress.Name:
			*np = *baselineIngress
			return nil
		case baselineEgress.Name:
			*np = *baselineEgress
			return nil
		case federationNP.Name:
			*np = *federationNP
			return nil
		default:
			return kerrors.NewNotFound(schema.GroupResource{Resource: "networkpolicies"}, key.Name)
		}
	}

	reconciler := newNetworkPolicyTestReconciler(t, fc)
	server := &v1alpha1.SpireServer{
		TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SpireServer"},
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "uid-1"},
		Spec:       v1alpha1.SpireServerSpec{ManagedNetworkPolicy: "true"},
	}

	if err := reconciler.reconcileNetworkPolicies(context.Background(), server, true); err != nil {
		t.Fatalf("reconcileNetworkPolicies: %v", err)
	}
	if fc.DeleteCallCount() != 0 {
		t.Fatalf("create-only mode must not delete federation NP, got %d deletes", fc.DeleteCallCount())
	}
}

func TestReconcileNetworkPolicies_FederationCreatesPolicies(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")

	fc := &fakes.FakeCustomCtrlClient{}
	fc.GetReturns(kerrors.NewNotFound(schema.GroupResource{Resource: "networkpolicies"}, "np"))
	fc.CreateReturns(nil)
	reconciler := newNetworkPolicyTestReconciler(t, fc)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "uid-1"},
		Spec: v1alpha1.SpireServerSpec{
			ManagedNetworkPolicy: "true",
			Federation:           &v1alpha1.FederationConfig{},
			Datastore:            v1alpha1.DataStore{DatabaseType: "sqlite3"},
		},
	}

	if err := reconciler.reconcileNetworkPolicies(context.Background(), server, false); err != nil {
		t.Fatalf("reconcileNetworkPolicies: %v", err)
	}
	expectedCreates := len(spireServerBaselineNetworkPolicyAssets) + len(spireServerFederationNetworkPolicyAssets)
	if fc.CreateCallCount() != expectedCreates {
		t.Fatalf("expected %d creates, got %d", expectedCreates, fc.CreateCallCount())
	}
}

func TestSpireServerEgressPolicy_AllowAll(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")
	allowAll := networkPolicyFromAsset(utils.SpireServerNetworkPolicyEgressAllowAllAssetName, nil)
	if len(allowAll.Spec.Egress) != 1 {
		t.Fatal("expected spire-server egress allow-all policy with one egress rule")
	}
	if !utils.NetworkPolicyAllowsAllEgress(allowAll) {
		t.Fatal("expected egress rule with empty To and Ports (allow-all)")
	}
}

func TestManagedNetworkPolicyEnabled(t *testing.T) {
	if !utils.ManagedNetworkPolicyEnabled("") {
		t.Fatal("empty should default to managed")
	}
	if !utils.ManagedNetworkPolicyEnabled("true") {
		t.Fatal("true should be managed")
	}
	if utils.ManagedNetworkPolicyEnabled("false") {
		t.Fatal("false should be unmanaged")
	}
}

func TestReconcile_UnmanagedNetworkPolicyPersistsWithoutReadyFailure(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")
	persisted := runServerReconcileForNetworkPolicy(t, "false", nil)
	if persisted.Status.NetworkPolicy == nil || persisted.Status.NetworkPolicy.ManagementState != v1alpha1.NetworkPolicyManagementUnmanaged {
		t.Fatalf("expected persisted Unmanaged networkPolicy, got %+v", persisted.Status.NetworkPolicy)
	}
	ready := apimeta.FindStatusCondition(persisted.Status.Conditions, v1alpha1.Ready)
	if ready != nil && ready.Status == metav1.ConditionFalse && strings.Contains(ready.Message, "NetworkPolicy reconcile failed") {
		t.Fatalf("unmanaged mode must not fail Ready for NetworkPolicy, got %+v", ready)
	}
}

func TestReconcile_NetworkPolicyErrorSetsReadyFalse(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", "zero-trust-workload-identity-manager")
	persisted := runServerReconcileForNetworkPolicy(t, "true", fmt.Errorf("networkpolicy api down"))
	ready := apimeta.FindStatusCondition(persisted.Status.Conditions, v1alpha1.Ready)
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != v1alpha1.ReasonFailed || !strings.Contains(ready.Message, "NetworkPolicy reconcile failed") {
		t.Fatalf("expected Ready=False for NetworkPolicy error, got %+v", ready)
	}
}

func runServerReconcileForNetworkPolicy(t *testing.T, managed string, npGetErr error) *v1alpha1.SpireServer {
	t.Helper()
	fc := &fakes.FakeCustomCtrlClient{}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		v1alpha1.AddToScheme,
		corev1.AddToScheme,
		appsv1.AddToScheme,
		rbacv1.AddToScheme,
		networkingv1.AddToScheme,
		admissionregistrationv1.AddToScheme,
		securityv1.AddToScheme,
		routev1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("AddToScheme: %v", err)
		}
	}
	reconciler := &SpireServerReconciler{
		ctrlClient:    fc,
		ctx:           context.Background(),
		log:           logr.Discard(),
		scheme:        scheme,
		eventRecorder: record.NewFakeRecorder(100),
	}
	server := &v1alpha1.SpireServer{
		TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SpireServer"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "cluster",
			UID:  "server-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: v1alpha1.GroupVersion.String(),
				Kind:       "ZeroTrustWorkloadIdentityManager",
				Name:       "cluster",
				UID:        "ztwim-uid",
			}},
		},
		Spec: v1alpha1.SpireServerSpec{
			ManagedNetworkPolicy: managed,
			JwtIssuer:            "https://example.org",
			CAValidity:           metav1.Duration{Duration: 24 * time.Hour},
			DefaultX509Validity:  metav1.Duration{Duration: time.Hour},
			DefaultJWTValidity:   metav1.Duration{Duration: 5 * time.Minute},
			Persistence:          v1alpha1.Persistence{Size: "1Gi"},
		},
	}
	ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ZeroTrustWorkloadIdentityManager"},
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "ztwim-uid"},
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			ClusterName:     "example-cluster",
			BundleConfigMap: "spire-bundle",
		},
	}
	fc.GetStub = func(_ context.Context, key client.ObjectKey, obj client.Object) error {
		switch typed := obj.(type) {
		case *v1alpha1.SpireServer:
			*typed = *server.DeepCopy()
			return nil
		case *v1alpha1.ZeroTrustWorkloadIdentityManager:
			*typed = *ztwim.DeepCopy()
			return nil
		case *networkingv1.NetworkPolicy:
			if npGetErr != nil {
				return npGetErr
			}
		}
		return kerrors.NewNotFound(schema.GroupResource{Resource: key.Name}, key.Name)
	}
	fc.CreateReturns(nil)
	fc.UpdateReturns(nil)
	var persisted *v1alpha1.SpireServer
	fc.StatusUpdateWithRetryStub = func(_ context.Context, obj client.Object, _ ...client.SubResourceUpdateOption) error {
		if got, ok := obj.(*v1alpha1.SpireServer); ok {
			persisted = got.DeepCopy()
		}
		return nil
	}
	_, err := reconciler.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}})
	if npGetErr == nil && err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if npGetErr != nil && err == nil {
		t.Fatal("expected NetworkPolicy reconcile error")
	}
	if persisted == nil {
		t.Fatal("expected status to be persisted")
	}
	return persisted
}

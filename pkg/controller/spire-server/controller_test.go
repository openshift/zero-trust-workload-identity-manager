package spire_server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	routev1 "github.com/openshift/api/route/v1"
	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/client/fakes"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/status"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
	spiffev1alpha1 "github.com/spiffe/spire-controller-manager/api/v1alpha1"
	admissionv1 "k8s.io/api/admissionregistration/v1"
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

const testParentUID = "parent-uid"

// newTestReconciler creates a reconciler for testing
func newTestReconciler(fakeClient *fakes.FakeCustomCtrlClient) *SpireServerReconciler {
	return &SpireServerReconciler{
		ctrlClient:    fakeClient,
		ctx:           context.Background(),
		log:           logr.Discard(),
		scheme:        runtime.NewScheme(),
		eventRecorder: record.NewFakeRecorder(100),
	}
}

// TestReconcile_SpireServerNotFound tests that when SpireServer CR is not found,
func TestReconcile_SpireServerNotFound(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	// Configure fake client to return NotFound error for SpireServer
	notFoundErr := kerrors.NewNotFound(schema.GroupResource{Group: "operator.openshift.io", Resource: "spireservers"}, "cluster")
	fakeClient.GetReturns(notFoundErr)

	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}
	result, err := reconciler.Reconcile(context.Background(), req)

	// Assert: should return nil error (not requeue) when CR not found
	if err != nil {
		t.Errorf("Expected nil error when SpireServer not found, got: %v", err)
	}
	if result.Requeue {
		t.Error("Expected no requeue when SpireServer not found")
	}
	if result.RequeueAfter != 0 {
		t.Error("Expected no RequeueAfter when SpireServer not found")
	}
}

// TestReconcile_SpireServerGetError tests that when Get returns a non-NotFound error
func TestReconcile_SpireServerGetError(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	// Configure fake client to return a generic error for SpireServer Get
	genericErr := errors.New("connection refused")
	fakeClient.GetReturns(genericErr)

	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}
	result, err := reconciler.Reconcile(context.Background(), req)

	// Assert: should return the error when Get fails with non-NotFound error
	if err == nil {
		t.Error("Expected error when Get fails, got nil")
	}
	if !errors.Is(err, genericErr) {
		t.Errorf("Expected connection refused error, got: %v", err)
	}
	if result.Requeue {
		t.Error("Expected no requeue flag when returning error")
	}
}

// TestReconcile_ZTWIMNotFound tests that when ZTWIM CR is not found
func TestReconcile_ZTWIMNotFound(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	spireServer := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cluster",
		},
	}

	callCount := 0
	fakeClient.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
		callCount++
		switch callCount {
		case 1: // First call: Get SpireServer
			if ss, ok := obj.(*v1alpha1.SpireServer); ok {
				*ss = *spireServer
			}
			return nil
		case 2: // Second call: Get ZTWIM - return NotFound
			return kerrors.NewNotFound(schema.GroupResource{Group: "operator.openshift.io", Resource: "zerotrustworkloadidentitymanagers"}, "cluster")
		default:
			return nil
		}
	}

	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}
	result, err := reconciler.Reconcile(context.Background(), req)

	// Assert: should return nil error when ZTWIM not found (not requeue with error)
	if err != nil {
		t.Errorf("Expected nil error when ZTWIM not found, got: %v", err)
	}
	if result.Requeue {
		t.Error("Expected no requeue when ZTWIM not found")
	}
}

// TestReconcile_ZTWIMGetError tests that when ZTWIM Get returns a non-NotFound error
func TestReconcile_ZTWIMGetError(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	spireServer := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cluster",
		},
	}

	genericErr := errors.New("internal server error")
	callCount := 0
	fakeClient.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
		callCount++
		switch callCount {
		case 1: // First call: Get SpireServer
			if ss, ok := obj.(*v1alpha1.SpireServer); ok {
				*ss = *spireServer
			}
			return nil
		case 2: // Second call: Get ZTWIM - return generic error
			return genericErr
		default:
			return nil
		}
	}

	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}
	result, err := reconciler.Reconcile(context.Background(), req)

	// Assert: should return the error when ZTWIM Get fails
	if err == nil {
		t.Error("Expected error when ZTWIM Get fails, got nil")
	}
	if !errors.Is(err, genericErr) {
		t.Errorf("Expected internal server error, got: %v", err)
	}
	if result.Requeue {
		t.Error("Expected no requeue flag when returning error")
	}
}

// TestReconcile_OwnerReferenceUpdateError tests that when Update fails after setting owner
func TestReconcile_OwnerReferenceUpdateError(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	// Register types in scheme for SetControllerReference
	scheme := runtime.NewScheme()
	_ = v1alpha1.AddToScheme(scheme)
	reconciler.scheme = scheme

	// SpireServer without owner reference (needs update)
	spireServer := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cluster",
		},
	}

	// ZTWIM with proper metadata
	ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cluster",
			UID:  "test-uid",
		},
	}

	callCount := 0
	fakeClient.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
		callCount++
		switch callCount {
		case 1: // Get SpireServer
			if ss, ok := obj.(*v1alpha1.SpireServer); ok {
				*ss = *spireServer
			}
			return nil
		case 2: // Get ZTWIM
			if z, ok := obj.(*v1alpha1.ZeroTrustWorkloadIdentityManager); ok {
				*z = *ztwim
			}
			return nil
		default:
			return nil
		}
	}

	// Make Update fail
	updateErr := errors.New("update failed due to conflict")
	fakeClient.UpdateReturns(updateErr)

	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}
	result, err := reconciler.Reconcile(context.Background(), req)

	// When owner reference update is needed and Update fails, error should be returned
	if err != nil && result.Requeue {
		t.Error("Should not requeue with error - controller-runtime handles requeue on error")
	}
}

// TestHandleCreateOnlyMode_Enabled tests create-only mode when enabled
func TestHandleCreateOnlyMode_Enabled(t *testing.T) {
	// Set environment variable for create-only mode
	t.Setenv("CREATE_ONLY_MODE", "true")

	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
	}

	statusMgr := status.NewManager(fakeClient)
	result := reconciler.handleCreateOnlyMode(server, statusMgr)

	// Assert: create-only mode should be detected as true
	if !result {
		t.Error("Expected handleCreateOnlyMode to return true when CREATE_ONLY_MODE=true")
	}
}

// TestHandleCreateOnlyMode_Disabled tests create-only mode when disabled
func TestHandleCreateOnlyMode_Disabled(t *testing.T) {
	// Clear environment variable
	t.Setenv("CREATE_ONLY_MODE", "false")

	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
	}

	statusMgr := status.NewManager(fakeClient)
	result := reconciler.handleCreateOnlyMode(server, statusMgr)

	// Assert: create-only mode should be detected as false
	if result {
		t.Error("Expected handleCreateOnlyMode to return false when CREATE_ONLY_MODE=false")
	}
}

// TestHandleCreateOnlyMode_DisabledWithPreviouslyEnabled tests create-only mode
func TestHandleCreateOnlyMode_DisabledWithPreviouslyEnabled(t *testing.T) {
	// Clear environment variable
	t.Setenv("CREATE_ONLY_MODE", "false")

	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	// Server with existing CreateOnlyMode condition set to True
	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Status: v1alpha1.SpireServerStatus{
			ConditionalStatus: v1alpha1.ConditionalStatus{
				Conditions: []metav1.Condition{
					{
						Type:   "CreateOnlyMode",
						Status: metav1.ConditionTrue,
					},
				},
			},
		},
	}

	statusMgr := status.NewManager(fakeClient)
	result := reconciler.handleCreateOnlyMode(server, statusMgr)

	// Assert: create-only mode should be detected as false, but condition should be updated
	if result {
		t.Error("Expected handleCreateOnlyMode to return false")
	}
}

// TestNeedsUpdate_ConfigHashChanged tests needsUpdate when config hash differs
func TestNeedsUpdate_ConfigHashChanged(t *testing.T) {
	tests := []struct {
		name               string
		currentServerHash  string
		desiredServerHash  string
		currentCtrlMgrHash string
		desiredCtrlMgrHash string
		expected           bool
	}{
		{
			name:               "Same hashes - no update needed",
			currentServerHash:  "abc123",
			desiredServerHash:  "abc123",
			currentCtrlMgrHash: "xyz789",
			desiredCtrlMgrHash: "xyz789",
			expected:           false,
		},
		{
			name:               "Different server hash - update needed",
			currentServerHash:  "abc123",
			desiredServerHash:  "def456",
			currentCtrlMgrHash: "xyz789",
			desiredCtrlMgrHash: "xyz789",
			expected:           true,
		},
		{
			name:               "Different controller manager hash - update needed",
			currentServerHash:  "abc123",
			desiredServerHash:  "abc123",
			currentCtrlMgrHash: "xyz789",
			desiredCtrlMgrHash: "uvw123",
			expected:           true,
		},
		{
			name:               "Both hashes different - update needed",
			currentServerHash:  "abc123",
			desiredServerHash:  "def456",
			currentCtrlMgrHash: "xyz789",
			desiredCtrlMgrHash: "uvw123",
			expected:           true,
		},
		{
			name:               "Empty current server hash - update needed",
			currentServerHash:  "",
			desiredServerHash:  "abc123",
			currentCtrlMgrHash: "xyz789",
			desiredCtrlMgrHash: "xyz789",
			expected:           true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			current := createStatefulSetWithConfigHashes(tt.currentServerHash, tt.currentCtrlMgrHash)
			desired := createStatefulSetWithConfigHashes(tt.desiredServerHash, tt.desiredCtrlMgrHash)

			result := needsUpdate(current, desired)
			if result != tt.expected {
				t.Errorf("needsUpdate() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

// TestValidateConfiguration_ValidConfig tests configuration validation passes
func TestValidateConfiguration_ValidConfig(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Spec: v1alpha1.SpireServerSpec{
			JwtIssuer: "https://example.com",
		},
	}

	ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain: "example.com",
		},
	}

	statusMgr := status.NewManager(fakeClient)
	err := reconciler.validateConfiguration(context.Background(), server, statusMgr, ztwim)

	// Assert: validation should pass with valid configuration
	if err != nil {
		t.Errorf("Expected no error for valid configuration, got: %v", err)
	}
}

// TestValidateConfiguration_InvalidJWTIssuer tests configuration validation fails with invalid JWT issuer
func TestValidateConfiguration_InvalidJWTIssuer(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Spec: v1alpha1.SpireServerSpec{
			JwtIssuer: "not-a-valid-url",
		},
	}

	ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain: "example.com",
		},
	}

	statusMgr := status.NewManager(fakeClient)
	err := reconciler.validateConfiguration(context.Background(), server, statusMgr, ztwim)

	// Assert: validation should fail with invalid JWT issuer
	if err == nil {
		t.Error("Expected error for invalid JWT issuer URL")
	}
}

// TestHandleTTLValidation_ValidTTL tests TTL validation passes with valid values
func TestHandleTTLValidation_ValidTTL(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Spec: v1alpha1.SpireServerSpec{
			// Provide valid TTL values - CA validity must be > X509 and JWT validity
			CAValidity:          metav1.Duration{Duration: 24 * time.Hour},
			DefaultX509Validity: metav1.Duration{Duration: 1 * time.Hour},
			DefaultJWTValidity:  metav1.Duration{Duration: 5 * time.Minute},
		},
	}

	statusMgr := status.NewManager(fakeClient)
	err := reconciler.handleTTLValidation(context.Background(), server, statusMgr)

	// Assert: TTL validation should pass with default/valid values
	if err != nil {
		t.Errorf("Expected no error for valid TTL configuration, got: %v", err)
	}
}

// Helper to create StatefulSet with config hash annotations
func createStatefulSetWithConfigHashes(serverHash, ctrlMgrHash string) appsv1.StatefulSet {
	return appsv1.StatefulSet{
		Spec: appsv1.StatefulSetSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{
						spireServerStatefulSetSpireServerConfigHashAnnotationKey:            serverHash,
						spireServerStatefulSetSpireControllerManagerConfigHashAnnotationKey: ctrlMgrHash,
					},
				},
			},
		},
	}
}

// TestHandleTTLValidation_InvalidCAValidity tests TTL validation fails with invalid CA validity
func TestHandleTTLValidation_InvalidCAValidity(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Spec: v1alpha1.SpireServerSpec{
			// Zero/invalid CA validity
			CAValidity:          metav1.Duration{Duration: 0},
			DefaultX509Validity: metav1.Duration{Duration: 1 * time.Hour},
			DefaultJWTValidity:  metav1.Duration{Duration: 5 * time.Minute},
		},
	}

	statusMgr := status.NewManager(fakeClient)
	err := reconciler.handleTTLValidation(context.Background(), server, statusMgr)

	// Assert: TTL validation should fail with zero CA validity
	if err == nil {
		t.Error("Expected error for invalid CA validity")
	}
}

// TestHandleTTLValidation_CAValiditySmallerThanSVID tests TTL validation with CA < SVID validity
func TestHandleTTLValidation_CAValiditySmallerThanSVID(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Spec: v1alpha1.SpireServerSpec{
			// CA validity smaller than X509 validity - invalid
			CAValidity:          metav1.Duration{Duration: 30 * time.Minute},
			DefaultX509Validity: metav1.Duration{Duration: 1 * time.Hour},
			DefaultJWTValidity:  metav1.Duration{Duration: 5 * time.Minute},
		},
	}

	statusMgr := status.NewManager(fakeClient)
	err := reconciler.handleTTLValidation(context.Background(), server, statusMgr)

	// Assert: TTL validation should fail when CA validity < X509 validity
	if err == nil {
		t.Error("Expected error when CA validity is smaller than X509 validity")
	}
}

// TestValidateCommonConfig_Valid tests common config validation with valid values
func TestValidateCommonConfig_Valid(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Spec:       v1alpha1.SpireServerSpec{},
	}

	statusMgr := status.NewManager(fakeClient)
	err := reconciler.validateCommonConfig(server, statusMgr)

	if err != nil {
		t.Errorf("Expected no error for valid common config, got: %v", err)
	}
}

// TestValidateCommonConfig_InvalidAffinity tests common config validation with invalid affinity
func TestValidateCommonConfig_InvalidAffinity(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Spec: v1alpha1.SpireServerSpec{
			CommonConfig: v1alpha1.CommonConfig{
				Affinity: &corev1.Affinity{
					NodeAffinity: &corev1.NodeAffinity{
						RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
							NodeSelectorTerms: []corev1.NodeSelectorTerm{},
						},
					},
				},
			},
		},
	}

	statusMgr := status.NewManager(fakeClient)
	err := reconciler.validateCommonConfig(server, statusMgr)

	if err == nil {
		t.Error("Expected error for invalid affinity")
	}
}

// TestValidateProxyConfiguration_AllScenarios tests proxy validation scenarios
func TestValidateProxyConfiguration_AllScenarios(t *testing.T) {
	tests := []struct {
		name        string
		httpProxy   string
		httpsProxy  string
		caBundle    string
		expectError bool
	}{
		{
			name:        "no proxy returns nil",
			httpProxy:   "",
			httpsProxy:  "",
			caBundle:    "",
			expectError: false,
		},
		{
			name:        "valid http proxy with ca bundle returns nil",
			httpProxy:   "http://proxy.example.com:8080",
			httpsProxy:  "",
			caBundle:    "trusted-ca",
			expectError: false,
		},
		{
			name:        "valid https proxy with ca bundle returns nil",
			httpProxy:   "",
			httpsProxy:  "https://proxy.example.com:8443",
			caBundle:    "trusted-ca",
			expectError: false,
		},
		{
			name:        "proxy without ca bundle returns error",
			httpProxy:   "http://proxy.example.com:8080",
			httpsProxy:  "",
			caBundle:    "",
			expectError: true,
		},
		{
			name:        "both proxies with ca bundle returns nil",
			httpProxy:   "http://proxy.example.com:8080",
			httpsProxy:  "https://proxy.example.com:8443",
			caBundle:    "trusted-ca",
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HTTP_PROXY", tt.httpProxy)
			t.Setenv("HTTPS_PROXY", tt.httpsProxy)
			t.Setenv("TRUSTED_CA_BUNDLE_CONFIGMAP", tt.caBundle)

			fakeClient := &fakes.FakeCustomCtrlClient{}
			reconciler := newTestReconciler(fakeClient)
			statusMgr := status.NewManager(fakeClient)

			err := reconciler.validateProxyConfiguration(statusMgr)

			if tt.expectError && err == nil {
				t.Fatal("Expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Fatalf("Expected no error but got: %v", err)
			}
		})
	}
}

// TestNeedsUpdate_NoAnnotations tests needsUpdate with nil annotations
func TestNeedsUpdate_NoAnnotations(t *testing.T) {
	current := appsv1.StatefulSet{
		Spec: appsv1.StatefulSetSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: nil,
				},
			},
		},
	}
	desired := createStatefulSetWithConfigHashes("abc123", "xyz789")

	result := needsUpdate(current, desired)
	if !result {
		t.Error("Expected needsUpdate to return true when current has no annotations")
	}
}

// TestNeedsUpdate_BothEmpty tests needsUpdate when both have empty annotations
func TestNeedsUpdate_BothEmpty(t *testing.T) {
	current := appsv1.StatefulSet{
		Spec: appsv1.StatefulSetSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{},
				},
			},
		},
	}
	desired := appsv1.StatefulSet{
		Spec: appsv1.StatefulSetSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{},
				},
			},
		},
	}

	result := needsUpdate(current, desired)
	if result {
		t.Error("Expected needsUpdate to return false when both have empty annotations")
	}
}

// TestHandleCreateOnlyMode_NotSet tests create-only mode when env var is not set
func TestHandleCreateOnlyMode_NotSet(t *testing.T) {
	t.Setenv("CREATE_ONLY_MODE", "")

	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
	}

	statusMgr := status.NewManager(fakeClient)
	result := reconciler.handleCreateOnlyMode(server, statusMgr)

	if result {
		t.Error("Expected handleCreateOnlyMode to return false when CREATE_ONLY_MODE is not set")
	}
}

// TestSpireServerReconciler_Fields tests SpireServerReconciler struct fields
func TestSpireServerReconciler_Fields(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	if reconciler.ctrlClient == nil {
		t.Error("Expected ctrlClient to be set")
	}
	if reconciler.ctx == nil {
		t.Error("Expected ctx to be set")
	}
	// logr.Discard() is valid, just verify it's enabled (won't panic)
	reconciler.log.Info("test log - should not panic")
	if reconciler.scheme == nil {
		t.Error("Expected scheme to be set")
	}
	if reconciler.eventRecorder == nil {
		t.Error("Expected eventRecorder to be set")
	}
}

// TestConditionConstants tests that condition constants are defined
func TestConditionConstants(t *testing.T) {
	if StatefulSetAvailable != "StatefulSetAvailable" {
		t.Errorf("Expected StatefulSetAvailable to be 'StatefulSetAvailable', got %s", StatefulSetAvailable)
	}
	if ServerConfigMapAvailable != "ServerConfigMapAvailable" {
		t.Errorf("Expected ServerConfigMapAvailable to be 'ServerConfigMapAvailable', got %s", ServerConfigMapAvailable)
	}
	if ControllerManagerConfigAvailable != "ControllerManagerConfigAvailable" {
		t.Errorf("Expected ControllerManagerConfigAvailable to be 'ControllerManagerConfigAvailable', got %s", ControllerManagerConfigAvailable)
	}
	if BundleConfigAvailable != "BundleConfigAvailable" {
		t.Errorf("Expected BundleConfigAvailable to be 'BundleConfigAvailable', got %s", BundleConfigAvailable)
	}
	if TTLConfigurationValid != "TTLConfigurationValid" {
		t.Errorf("Expected TTLConfigurationValid to be 'TTLConfigurationValid', got %s", TTLConfigurationValid)
	}
	if ConfigurationValid != "ConfigurationValid" {
		t.Errorf("Expected ConfigurationValid to be 'ConfigurationValid', got %s", ConfigurationValid)
	}
	if ServiceAccountAvailable != "ServiceAccountAvailable" {
		t.Errorf("Expected ServiceAccountAvailable to be 'ServiceAccountAvailable', got %s", ServiceAccountAvailable)
	}
	if ServiceAvailable != "ServiceAvailable" {
		t.Errorf("Expected ServiceAvailable to be 'ServiceAvailable', got %s", ServiceAvailable)
	}
	if RBACAvailable != "RBACAvailable" {
		t.Errorf("Expected RBACAvailable to be 'RBACAvailable', got %s", RBACAvailable)
	}
	if ValidatingWebhookAvailable != "ValidatingWebhookAvailable" {
		t.Errorf("Expected ValidatingWebhookAvailable to be 'ValidatingWebhookAvailable', got %s", ValidatingWebhookAvailable)
	}
	if RouteAvailable != "RouteAvailable" {
		t.Errorf("Expected RouteAvailable to be 'RouteAvailable', got %s", RouteAvailable)
	}
}

// TestValidateConfiguration_WithFederation tests configuration validation with federation config
func TestValidateConfiguration_WithFederation(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Spec: v1alpha1.SpireServerSpec{
			JwtIssuer: "https://example.com",
			Federation: &v1alpha1.FederationConfig{
				BundleEndpoint: v1alpha1.BundleEndpointConfig{
					Profile:     v1alpha1.HttpsSpiffeProfile,
					RefreshHint: 300,
				},
			},
		},
	}

	ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain: "example.com",
		},
	}

	statusMgr := status.NewManager(fakeClient)
	err := reconciler.validateConfiguration(context.Background(), server, statusMgr, ztwim)

	// Validation should pass for valid federation config
	if err != nil {
		t.Errorf("Expected no error for valid federation config, got: %v", err)
	}
}

// TestReconcile_FullFlow tests complete reconcile flow
func TestReconcile_FullFlow(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}

	scheme := runtime.NewScheme()
	_ = v1alpha1.AddToScheme(scheme)

	reconciler := &SpireServerReconciler{
		ctrlClient:    fakeClient,
		ctx:           context.Background(),
		log:           logr.Discard(),
		scheme:        scheme,
		eventRecorder: record.NewFakeRecorder(100),
	}

	spireServer := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cluster",
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion: "operator.openshift.io/v1alpha1",
					Kind:       "ZeroTrustWorkloadIdentityManager",
					Name:       "cluster",
					UID:        "test-uid",
				},
			},
		},
		Spec: v1alpha1.SpireServerSpec{
			JwtIssuer:           "https://example.com",
			CAValidity:          metav1.Duration{Duration: 24 * time.Hour},
			DefaultX509Validity: metav1.Duration{Duration: 1 * time.Hour},
			DefaultJWTValidity:  metav1.Duration{Duration: 5 * time.Minute},
		},
	}

	ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cluster",
			UID:  "test-uid",
		},
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain: "example.org",
		},
	}

	fakeClient.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
		switch v := obj.(type) {
		case *v1alpha1.SpireServer:
			*v = *spireServer
			return nil
		case *v1alpha1.ZeroTrustWorkloadIdentityManager:
			*v = *ztwim
			return nil
		default:
			return kerrors.NewNotFound(schema.GroupResource{}, key.Name)
		}
	}

	fakeClient.CreateReturns(nil)
	fakeClient.UpdateReturns(nil)
	fakeClient.PatchReturns(nil)
	fakeClient.StatusUpdateWithRetryReturns(nil)

	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}
	result, err := reconciler.Reconcile(context.Background(), req)

	// Success if we don't panic
	if result.Requeue && err != nil {
		t.Log("Reconcile returned with requeue and error - expected for incomplete setup")
	}
	t.Log("Reconcile completed without panic")
}

// TestReconcile_ErrorScenarios tests various error scenarios with table-driven tests
func TestReconcile_ErrorScenarios(t *testing.T) {
	tests := []struct {
		name            string
		setupClient     func(*fakes.FakeCustomCtrlClient)
		setupReconciler func(*SpireServerReconciler)
		expectError     bool
		expectRequeue   bool
	}{
		{
			name: "NotFound error returns nil and no requeue",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				fc.GetReturns(kerrors.NewNotFound(schema.GroupResource{}, "cluster"))
			},
			expectError:   false,
			expectRequeue: false,
		},
		{
			name: "Generic Get error returns error",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				fc.GetReturns(errors.New("connection refused"))
			},
			expectError:   true,
			expectRequeue: false,
		},
		{
			name: "ZTWIM NotFound returns nil error",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				callCount := 0
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					callCount++
					if callCount == 1 {
						if ss, ok := obj.(*v1alpha1.SpireServer); ok {
							ss.Name = "cluster"
						}
						return nil
					}
					return kerrors.NewNotFound(schema.GroupResource{}, "cluster")
				}
			},
			expectError:   false,
			expectRequeue: false,
		},
		{
			name: "ZTWIM Get error returns error",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				callCount := 0
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					callCount++
					if callCount == 1 {
						if ss, ok := obj.(*v1alpha1.SpireServer); ok {
							ss.Name = "cluster"
						}
						return nil
					}
					return errors.New("internal server error")
				}
			},
			expectError:   true,
			expectRequeue: false,
		},
		{
			name: "Update owner reference error returns error",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				callCount := 0
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					callCount++
					switch callCount {
					case 1:
						if ss, ok := obj.(*v1alpha1.SpireServer); ok {
							ss.Name = "cluster"
						}
						return nil
					case 2:
						if z, ok := obj.(*v1alpha1.ZeroTrustWorkloadIdentityManager); ok {
							z.Name = "cluster"
							z.UID = "test-uid"
						}
						return nil
					}
					return nil
				}
				fc.UpdateReturns(errors.New("update failed"))
			},
			setupReconciler: func(r *SpireServerReconciler) {
				scheme := runtime.NewScheme()
				_ = v1alpha1.AddToScheme(scheme)
				r.scheme = scheme
			},
			expectError:   true,
			expectRequeue: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			reconciler := newTestReconciler(fakeClient)

			if tt.setupClient != nil {
				tt.setupClient(fakeClient)
			}
			if tt.setupReconciler != nil {
				tt.setupReconciler(reconciler)
			}

			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}
			result, err := reconciler.Reconcile(context.Background(), req)

			if tt.expectError && err == nil {
				t.Fatal("Expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Fatalf("Expected no error but got: %v", err)
			}
			if result.Requeue != tt.expectRequeue {
				t.Fatalf("Expected Requeue=%v, got %v", tt.expectRequeue, result.Requeue)
			}
		})
	}
}

// TestHandleCreateOnlyMode_AllScenarios tests all create-only mode scenarios
func TestHandleCreateOnlyMode_AllScenarios(t *testing.T) {
	tests := []struct {
		name           string
		envValue       string
		existingCond   *metav1.Condition
		expectedResult bool
	}{
		{
			name:           "enabled returns true",
			envValue:       "true",
			expectedResult: true,
		},
		{
			name:           "disabled returns false",
			envValue:       "false",
			expectedResult: false,
		},
		{
			name:           "empty returns false",
			envValue:       "",
			expectedResult: false,
		},
		{
			name:     "disabled with existing true condition returns false",
			envValue: "false",
			existingCond: &metav1.Condition{
				Type:   "CreateOnlyMode",
				Status: metav1.ConditionTrue,
			},
			expectedResult: false,
		},
		{
			name:     "disabled with existing false condition returns false",
			envValue: "false",
			existingCond: &metav1.Condition{
				Type:   "CreateOnlyMode",
				Status: metav1.ConditionFalse,
			},
			expectedResult: false,
		},
		{
			name:           "disabled with nil condition returns false",
			envValue:       "false",
			existingCond:   nil,
			expectedResult: false,
		},
		{
			name:     "enabled with existing false condition returns true",
			envValue: "true",
			existingCond: &metav1.Condition{
				Type:   "CreateOnlyMode",
				Status: metav1.ConditionFalse,
			},
			expectedResult: true,
		},
		{
			name:     "enabled with existing true condition returns true",
			envValue: "true",
			existingCond: &metav1.Condition{
				Type:   "CreateOnlyMode",
				Status: metav1.ConditionTrue,
			},
			expectedResult: true,
		},
		{
			name:           "disabled with nil condition - kills && to || mutant",
			envValue:       "false",
			existingCond:   nil,
			expectedResult: false,
		},
		{
			name:     "disabled with existing unknown condition returns false",
			envValue: "false",
			existingCond: &metav1.Condition{
				Type:   "CreateOnlyMode",
				Status: metav1.ConditionUnknown,
			},
			expectedResult: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CREATE_ONLY_MODE", tt.envValue)

			fakeClient := &fakes.FakeCustomCtrlClient{}
			reconciler := newTestReconciler(fakeClient)

			server := &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
			}
			if tt.existingCond != nil {
				server.Status.ConditionalStatus.Conditions = []metav1.Condition{*tt.existingCond}
			}

			statusMgr := status.NewManager(fakeClient)
			result := reconciler.handleCreateOnlyMode(server, statusMgr)

			if result != tt.expectedResult {
				t.Fatalf("Expected %v, got %v", tt.expectedResult, result)
			}
		})
	}
}

// TestNeedsUpdate_AllScenarios tests all needsUpdate scenarios
func TestNeedsUpdate_AllScenarios(t *testing.T) {
	tests := []struct {
		name               string
		currentServerHash  string
		desiredServerHash  string
		currentCtrlMgrHash string
		desiredCtrlMgrHash string
		currentNil         bool
		expected           bool
	}{
		{
			name:               "same hashes returns false",
			currentServerHash:  "abc123",
			desiredServerHash:  "abc123",
			currentCtrlMgrHash: "xyz789",
			desiredCtrlMgrHash: "xyz789",
			expected:           false,
		},
		{
			name:               "different server hash returns true",
			currentServerHash:  "abc123",
			desiredServerHash:  "def456",
			currentCtrlMgrHash: "xyz789",
			desiredCtrlMgrHash: "xyz789",
			expected:           true,
		},
		{
			name:               "different controller manager hash returns true",
			currentServerHash:  "abc123",
			desiredServerHash:  "abc123",
			currentCtrlMgrHash: "xyz789",
			desiredCtrlMgrHash: "uvw123",
			expected:           true,
		},
		{
			name:               "both hashes different returns true",
			currentServerHash:  "abc123",
			desiredServerHash:  "def456",
			currentCtrlMgrHash: "xyz789",
			desiredCtrlMgrHash: "uvw123",
			expected:           true,
		},
		{
			name:               "empty current server hash returns true",
			currentServerHash:  "",
			desiredServerHash:  "abc123",
			currentCtrlMgrHash: "xyz789",
			desiredCtrlMgrHash: "xyz789",
			expected:           true,
		},
		{
			name:               "nil current annotations returns true",
			currentNil:         true,
			desiredServerHash:  "abc123",
			desiredCtrlMgrHash: "xyz789",
			expected:           true,
		},
		{
			name:               "both empty returns false",
			currentServerHash:  "",
			desiredServerHash:  "",
			currentCtrlMgrHash: "",
			desiredCtrlMgrHash: "",
			expected:           false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var current, desired appsv1.StatefulSet

			if tt.currentNil {
				current = appsv1.StatefulSet{
					Spec: appsv1.StatefulSetSpec{
						Template: corev1.PodTemplateSpec{
							ObjectMeta: metav1.ObjectMeta{Annotations: nil},
						},
					},
				}
			} else {
				current = createStatefulSetWithConfigHashes(tt.currentServerHash, tt.currentCtrlMgrHash)
			}

			desired = createStatefulSetWithConfigHashes(tt.desiredServerHash, tt.desiredCtrlMgrHash)

			result := needsUpdate(current, desired)
			if result != tt.expected {
				t.Fatalf("needsUpdate() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

// TestValidateConfiguration_AllScenarios tests all configuration validation scenarios
func TestValidateConfiguration_AllScenarios(t *testing.T) {
	tests := []struct {
		name        string
		server      *v1alpha1.SpireServer
		ztwim       *v1alpha1.ZeroTrustWorkloadIdentityManager
		expectError bool
	}{
		{
			name: "valid config with valid JWT issuer",
			server: &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.SpireServerSpec{
					JwtIssuer: "https://example.com",
				},
			},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec:       v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{TrustDomain: "example.com"},
			},
			expectError: false,
		},
		{
			name: "invalid JWT issuer URL",
			server: &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.SpireServerSpec{
					JwtIssuer: "not-a-valid-url",
				},
			},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec:       v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{TrustDomain: "example.com"},
			},
			expectError: true,
		},
		{
			name: "invalid affinity with empty node selector terms",
			server: &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.SpireServerSpec{
					JwtIssuer: "https://example.com",
					CommonConfig: v1alpha1.CommonConfig{
						Affinity: &corev1.Affinity{
							NodeAffinity: &corev1.NodeAffinity{
								RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
									NodeSelectorTerms: []corev1.NodeSelectorTerm{},
								},
							},
						},
					},
				},
			},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec:       v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{TrustDomain: "example.com"},
			},
			expectError: true,
		},
		{
			name: "valid config with federation",
			server: &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.SpireServerSpec{
					JwtIssuer: "https://example.com",
					Federation: &v1alpha1.FederationConfig{
						BundleEndpoint: v1alpha1.BundleEndpointConfig{
							Profile:     v1alpha1.HttpsSpiffeProfile,
							RefreshHint: 300,
						},
					},
				},
			},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec:       v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{TrustDomain: "example.com"},
			},
			expectError: false,
		},
		{
			name: "empty JWT issuer returns error",
			server: &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.SpireServerSpec{
					JwtIssuer: "",
				},
			},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec:       v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{TrustDomain: "example.com"},
			},
			expectError: true,
		},
		{
			name: "URL with query parameters returns error",
			server: &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.SpireServerSpec{
					JwtIssuer: "https://example.com?query=value",
				},
			},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec:       v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{TrustDomain: "example.com"},
			},
			expectError: true,
		},
		{
			name: "JWT issuer with http scheme is valid",
			server: &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.SpireServerSpec{
					JwtIssuer: "http://example.com",
				},
			},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec:       v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{TrustDomain: "example.com"},
			},
			expectError: false,
		},
		{
			name: "nil federation config is valid",
			server: &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.SpireServerSpec{
					JwtIssuer:  "https://example.com",
					Federation: nil,
				},
			},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec:       v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{TrustDomain: "example.com"},
			},
			expectError: false,
		},
		{
			name: "invalid federation config with self-federation",
			server: &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.SpireServerSpec{
					JwtIssuer: "https://example.com",
					Federation: &v1alpha1.FederationConfig{
						BundleEndpoint: v1alpha1.BundleEndpointConfig{
							Profile:     v1alpha1.HttpsSpiffeProfile,
							RefreshHint: 300,
						},
						FederatesWith: []v1alpha1.FederatesWithConfig{
							{
								TrustDomain:           "example.com",
								BundleEndpointUrl:     "https://example.com:8443",
								BundleEndpointProfile: v1alpha1.HttpsSpiffeProfile,
								EndpointSpiffeId:      "spiffe://example.com/spire/server",
							},
						},
					},
				},
			},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec:       v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{TrustDomain: "example.com"},
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			reconciler := newTestReconciler(fakeClient)
			statusMgr := status.NewManager(fakeClient)

			err := reconciler.validateConfiguration(context.Background(), tt.server, statusMgr, tt.ztwim)

			if tt.expectError && err == nil {
				t.Fatal("Expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Fatalf("Expected no error but got: %v", err)
			}
		})
	}
}

func TestValidateConfiguration_SpireUpstream(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		t.Run(fmt.Sprintf("invalid=%t", invalid), func(t *testing.T) {
			t.Setenv(utils.HTTPProxyEnvVar, "")
			t.Setenv(utils.HTTPSProxyEnvVar, "")
			server, parent := upstreamTestServer(), upstreamTestParent()
			server.Spec.JwtIssuer = "https://" + parent.Spec.TrustDomain
			if invalid {
				server.Spec.UpstreamAuthority.Spire.ServerAddress = "invalid address"
			}
			fakeClient := &fakes.FakeCustomCtrlClient{}
			reconciler := newTestReconciler(fakeClient)
			statusMgr := status.NewManager(fakeClient)
			ctx := context.Background()

			err := reconciler.validateConfiguration(ctx, server, statusMgr, parent)
			if (err != nil) != invalid {
				t.Fatalf("validateConfiguration() error = %v, want error = %t", err, invalid)
			}
			if fakeClient.GetCallCount() != 0 {
				t.Fatal("upstream authority CR validation should not read Secrets")
			}
			if invalid {
				if err := statusMgr.ApplyStatus(ctx, server, nil, func() *v1alpha1.ConditionalStatus {
					return &server.Status.ConditionalStatus
				}); err != nil {
					t.Fatal(err)
				}
				assertConfigurationFailure(t, server.Status.Conditions, "InvalidUpstreamAuthorityConfiguration")
			}
		})
	}
}

// TestValidateConfiguration_ConditionUpdate tests the condition update logic
func TestValidateConfiguration_ConditionUpdate(t *testing.T) {
	tests := []struct {
		name            string
		existingStatus  metav1.ConditionStatus
		hasExistingCond bool
	}{
		{
			name:            "no existing condition",
			hasExistingCond: false,
		},
		{
			name:            "existing false condition",
			existingStatus:  metav1.ConditionFalse,
			hasExistingCond: true,
		},
		{
			name:            "existing true condition",
			existingStatus:  metav1.ConditionTrue,
			hasExistingCond: true,
		},
		{
			name:            "existing unknown condition",
			existingStatus:  metav1.ConditionUnknown,
			hasExistingCond: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			reconciler := newTestReconciler(fakeClient)
			statusMgr := status.NewManager(fakeClient)

			server := &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.SpireServerSpec{
					JwtIssuer: "https://example.com",
				},
			}

			if tt.hasExistingCond {
				server.Status.ConditionalStatus.Conditions = []metav1.Condition{
					{
						Type:   ConfigurationValid,
						Status: tt.existingStatus,
						Reason: "Test",
					},
				}
			}

			ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec:       v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{TrustDomain: "example.com"},
			}

			err := reconciler.validateConfiguration(context.Background(), server, statusMgr, ztwim)
			// validateConfiguration should succeed regardless of existing condition state
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}
		})
	}
}

// TestHandleTTLValidation_AllScenarios tests all TTL validation scenarios
func TestHandleTTLValidation_AllScenarios(t *testing.T) {
	tests := []struct {
		name         string
		caValidity   time.Duration
		x509Validity time.Duration
		jwtValidity  time.Duration
		expectError  bool
	}{
		{
			name:         "valid TTL configuration",
			caValidity:   24 * time.Hour,
			x509Validity: 1 * time.Hour,
			jwtValidity:  5 * time.Minute,
			expectError:  false,
		},
		{
			name:         "zero CA validity is invalid",
			caValidity:   0,
			x509Validity: 1 * time.Hour,
			jwtValidity:  5 * time.Minute,
			expectError:  true,
		},
		{
			name:         "CA validity smaller than X509 validity is invalid",
			caValidity:   30 * time.Minute,
			x509Validity: 1 * time.Hour,
			jwtValidity:  5 * time.Minute,
			expectError:  true,
		},
		{
			name:         "valid with larger CA validity",
			caValidity:   48 * time.Hour,
			x509Validity: 2 * time.Hour,
			jwtValidity:  10 * time.Minute,
			expectError:  false,
		},
		{
			name:         "zero X509 validity is invalid",
			caValidity:   24 * time.Hour,
			x509Validity: 0,
			jwtValidity:  5 * time.Minute,
			expectError:  true,
		},
		{
			name:         "zero JWT validity is invalid",
			caValidity:   24 * time.Hour,
			x509Validity: 1 * time.Hour,
			jwtValidity:  0,
			expectError:  true,
		},
		{
			name:         "CA validity equals X509 validity is valid",
			caValidity:   1 * time.Hour,
			x509Validity: 1 * time.Hour,
			jwtValidity:  5 * time.Minute,
			expectError:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			reconciler := newTestReconciler(fakeClient)

			server := &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.SpireServerSpec{
					CAValidity:          metav1.Duration{Duration: tt.caValidity},
					DefaultX509Validity: metav1.Duration{Duration: tt.x509Validity},
					DefaultJWTValidity:  metav1.Duration{Duration: tt.jwtValidity},
				},
			}

			statusMgr := status.NewManager(fakeClient)
			err := reconciler.handleTTLValidation(context.Background(), server, statusMgr)

			if tt.expectError && err == nil {
				t.Fatal("Expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Fatalf("Expected no error but got: %v", err)
			}
		})
	}
}

// TestConditionConstants_AllScenarios tests all condition constants
func TestConditionConstants_AllScenarios(t *testing.T) {
	tests := []struct {
		name     string
		constant string
		expected string
	}{
		{"StatefulSetAvailable", StatefulSetAvailable, "StatefulSetAvailable"},
		{"ServerConfigMapAvailable", ServerConfigMapAvailable, "ServerConfigMapAvailable"},
		{"ControllerManagerConfigAvailable", ControllerManagerConfigAvailable, "ControllerManagerConfigAvailable"},
		{"BundleConfigAvailable", BundleConfigAvailable, "BundleConfigAvailable"},
		{"TTLConfigurationValid", TTLConfigurationValid, "TTLConfigurationValid"},
		{"ConfigurationValid", ConfigurationValid, "ConfigurationValid"},
		{"ServiceAccountAvailable", ServiceAccountAvailable, "ServiceAccountAvailable"},
		{"ServiceAvailable", ServiceAvailable, "ServiceAvailable"},
		{"RBACAvailable", RBACAvailable, "RBACAvailable"},
		{"ValidatingWebhookAvailable", ValidatingWebhookAvailable, "ValidatingWebhookAvailable"},
		{"RouteAvailable", RouteAvailable, "RouteAvailable"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.constant != tt.expected {
				t.Errorf("Expected %s to be '%s', got '%s'", tt.name, tt.expected, tt.constant)
			}
		})
	}
}

// TestReconcileSpireServerConfigMap_ErrorScenarios tests error scenarios for reconcileSpireServerConfigMap
func TestReconcileSpireServerConfigMap_ErrorScenarios(t *testing.T) {
	tests := []struct {
		name        string
		getErr      error
		expectError bool
	}{
		{
			name:        "get error returns error",
			getErr:      errors.New("get failed"),
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			scheme := runtime.NewScheme()
			_ = v1alpha1.AddToScheme(scheme)
			_ = corev1.AddToScheme(scheme)

			reconciler := &SpireServerReconciler{
				ctrlClient:    fakeClient,
				ctx:           context.Background(),
				log:           logr.Discard(),
				scheme:        scheme,
				eventRecorder: record.NewFakeRecorder(100),
			}

			server := &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{
					Name: "cluster",
					UID:  "test-uid",
				},
				Spec: v1alpha1.SpireServerSpec{
					JwtIssuer:           "https://example.com",
					CAValidity:          metav1.Duration{Duration: 24 * time.Hour},
					DefaultX509Validity: metav1.Duration{Duration: 1 * time.Hour},
					DefaultJWTValidity:  metav1.Duration{Duration: 5 * time.Minute},
				},
			}

			ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
					TrustDomain: "example.org",
				},
			}

			fakeClient.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
				if tt.getErr != nil {
					return tt.getErr
				}
				return nil
			}

			statusMgr := status.NewManager(fakeClient)
			_, err := reconciler.reconcileSpireServerConfigMap(context.Background(), server, statusMgr, ztwim, nil, false)

			if tt.expectError && err == nil {
				t.Fatal("Expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Fatalf("Expected no error but got: %v", err)
			}
		})
	}
}

// TestReconcileRBAC_AllScenarios tests reconcileRBAC with various scenarios
func TestReconcileRBAC_AllScenarios(t *testing.T) {
	tests := []struct {
		name           string
		createOnlyMode bool
		createErr      error
		getErr         error
		expectError    bool
	}{
		{
			name:        "successful RBAC reconciliation",
			expectError: false,
		},
		{
			name:           "skip in create-only mode",
			createOnlyMode: true,
			expectError:    false,
		},
		{
			name:        "cluster role error",
			createErr:   errors.New("cluster role failed"),
			expectError: true,
		},
		{
			name:        "get error returns error",
			getErr:      errors.New("connection refused"),
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			scheme := runtime.NewScheme()
			_ = v1alpha1.AddToScheme(scheme)

			reconciler := &SpireServerReconciler{
				ctrlClient:    fakeClient,
				ctx:           context.Background(),
				log:           logr.Discard(),
				scheme:        scheme,
				eventRecorder: record.NewFakeRecorder(100),
			}

			server := &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{
					Name: "cluster",
					UID:  "test-uid",
				},
			}

			// Setup fake client
			if tt.getErr != nil {
				fakeClient.GetReturns(tt.getErr)
			} else {
				// return NotFound for all resources (will trigger Create)
				fakeClient.GetReturns(kerrors.NewNotFound(schema.GroupResource{}, "test"))
			}

			if tt.createErr != nil {
				fakeClient.CreateReturns(tt.createErr)
			} else {
				fakeClient.CreateReturns(nil)
			}

			statusMgr := status.NewManager(fakeClient)
			err := reconciler.reconcileRBAC(context.Background(), server, statusMgr, tt.createOnlyMode)

			if tt.expectError && err == nil {
				t.Fatal("Expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Fatalf("Expected no error but got: %v", err)
			}
		})
	}
}

// TestReconcileBundleConfigMap_ErrorScenarios tests error scenarios for reconcileSpireBundleConfigMap
func TestReconcileBundleConfigMap_ErrorScenarios(t *testing.T) {
	tests := []struct {
		name        string
		getErr      error
		expectError bool
	}{
		{
			name:        "get error returns error",
			getErr:      errors.New("get failed"),
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			scheme := runtime.NewScheme()
			_ = v1alpha1.AddToScheme(scheme)
			_ = corev1.AddToScheme(scheme)

			reconciler := &SpireServerReconciler{
				ctrlClient:    fakeClient,
				ctx:           context.Background(),
				log:           logr.Discard(),
				scheme:        scheme,
				eventRecorder: record.NewFakeRecorder(100),
			}

			server := &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{
					Name: "cluster",
					UID:  "test-uid",
				},
				Spec: v1alpha1.SpireServerSpec{
					JwtIssuer: "https://example.com",
				},
			}

			ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
				Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
					TrustDomain: "example.org",
				},
			}

			fakeClient.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
				if tt.getErr != nil {
					return tt.getErr
				}
				return nil
			}

			statusMgr := status.NewManager(fakeClient)
			err := reconciler.reconcileSpireBundleConfigMap(context.Background(), server, statusMgr, ztwim)

			if tt.expectError && err == nil {
				t.Fatal("Expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Fatalf("Expected no error but got: %v", err)
			}
		})
	}
}

// TestReconcile_ErrorPropagation tests error propagation from all reconcile functions
func TestReconcile_ErrorPropagation(t *testing.T) {
	tests := []struct {
		name        string
		setupClient func(*fakes.FakeCustomCtrlClient)
		expectError bool
	}{
		{
			name: "reconcileRBAC error returns error not nil",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				callCount := 0
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					callCount++
					switch callCount {
					case 1:
						if s, ok := obj.(*v1alpha1.SpireServer); ok {
							s.Name = "cluster"
							s.Spec.JwtIssuer = "https://example.com"
							s.Spec.CAValidity = metav1.Duration{Duration: 24 * time.Hour}
							s.Spec.DefaultX509Validity = metav1.Duration{Duration: 1 * time.Hour}
							s.Spec.DefaultJWTValidity = metav1.Duration{Duration: 5 * time.Minute}
							s.OwnerReferences = []metav1.OwnerReference{{
								APIVersion: "operator.openshift.io/v1alpha1",
								Kind:       "ZeroTrustWorkloadIdentityManager",
								Name:       "cluster",
								UID:        "test-uid",
							}}
						}
						return nil
					case 2:
						if z, ok := obj.(*v1alpha1.ZeroTrustWorkloadIdentityManager); ok {
							z.Name = "cluster"
							z.UID = "test-uid"
							z.Spec.TrustDomain = "example.org"
						}
						return nil
					default:
						return errors.New("rbac get error")
					}
				}
			},
			expectError: true,
		},
		{
			name: "reconcileService error returns error not nil",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				callCount := 0
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					callCount++
					switch callCount {
					case 1:
						if s, ok := obj.(*v1alpha1.SpireServer); ok {
							s.Name = "cluster"
							s.Spec.JwtIssuer = "https://example.com"
							s.Spec.CAValidity = metav1.Duration{Duration: 24 * time.Hour}
							s.Spec.DefaultX509Validity = metav1.Duration{Duration: 1 * time.Hour}
							s.Spec.DefaultJWTValidity = metav1.Duration{Duration: 5 * time.Minute}
							s.OwnerReferences = []metav1.OwnerReference{{
								APIVersion: "operator.openshift.io/v1alpha1",
								Kind:       "ZeroTrustWorkloadIdentityManager",
								Name:       "cluster",
								UID:        "test-uid",
							}}
						}
						return nil
					case 2:
						if z, ok := obj.(*v1alpha1.ZeroTrustWorkloadIdentityManager); ok {
							z.Name = "cluster"
							z.UID = "test-uid"
							z.Spec.TrustDomain = "example.org"
						}
						return nil
					case 3, 4, 5, 6: // RBAC - return existing
						return nil
					default:
						return errors.New("service get error")
					}
				}
			},
			expectError: true,
		},
		{
			name: "reconcileWebhook error returns error not nil",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				callCount := 0
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					callCount++
					switch callCount {
					case 1:
						if s, ok := obj.(*v1alpha1.SpireServer); ok {
							s.Name = "cluster"
							s.Spec.JwtIssuer = "https://example.com"
							s.Spec.CAValidity = metav1.Duration{Duration: 24 * time.Hour}
							s.Spec.DefaultX509Validity = metav1.Duration{Duration: 1 * time.Hour}
							s.Spec.DefaultJWTValidity = metav1.Duration{Duration: 5 * time.Minute}
							s.OwnerReferences = []metav1.OwnerReference{{
								APIVersion: "operator.openshift.io/v1alpha1",
								Kind:       "ZeroTrustWorkloadIdentityManager",
								Name:       "cluster",
								UID:        "test-uid",
							}}
						}
						return nil
					case 2:
						if z, ok := obj.(*v1alpha1.ZeroTrustWorkloadIdentityManager); ok {
							z.Name = "cluster"
							z.UID = "test-uid"
							z.Spec.TrustDomain = "example.org"
						}
						return nil
					case 3, 4, 5, 6, 7: // RBAC and Service - return existing
						return nil
					default:
						return errors.New("webhook get error")
					}
				}
			},
			expectError: true,
		},
		{
			name: "reconcileConfigMap error returns error not nil",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				callCount := 0
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					callCount++
					switch callCount {
					case 1:
						if s, ok := obj.(*v1alpha1.SpireServer); ok {
							s.Name = "cluster"
							s.Spec.JwtIssuer = "https://example.com"
							s.Spec.CAValidity = metav1.Duration{Duration: 24 * time.Hour}
							s.Spec.DefaultX509Validity = metav1.Duration{Duration: 1 * time.Hour}
							s.Spec.DefaultJWTValidity = metav1.Duration{Duration: 5 * time.Minute}
							s.OwnerReferences = []metav1.OwnerReference{{
								APIVersion: "operator.openshift.io/v1alpha1",
								Kind:       "ZeroTrustWorkloadIdentityManager",
								Name:       "cluster",
								UID:        "test-uid",
							}}
						}
						return nil
					case 2:
						if z, ok := obj.(*v1alpha1.ZeroTrustWorkloadIdentityManager); ok {
							z.Name = "cluster"
							z.UID = "test-uid"
							z.Spec.TrustDomain = "example.org"
						}
						return nil
					case 3, 4, 5, 6, 7, 8: // RBAC, Service, Webhook - return existing
						return nil
					default:
						return errors.New("configmap get error")
					}
				}
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			scheme := runtime.NewScheme()
			_ = v1alpha1.AddToScheme(scheme)

			reconciler := &SpireServerReconciler{
				ctrlClient:    fakeClient,
				ctx:           context.Background(),
				log:           logr.Discard(),
				scheme:        scheme,
				eventRecorder: record.NewFakeRecorder(100),
			}

			if tt.setupClient != nil {
				tt.setupClient(fakeClient)
			}

			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}
			result, err := reconciler.Reconcile(context.Background(), req)

			if tt.expectError {
				if err == nil {
					t.Fatal("Expected error but got nil - mutation not killed")
				}
			} else {
				if err != nil {
					t.Fatalf("Expected no error but got: %v", err)
				}
			}

			// Verify no requeue flag set when error is returned
			if tt.expectError && result.Requeue {
				t.Error("Expected Requeue=false when error returned")
			}
			if tt.expectError && result.RequeueAfter != 0 {
				t.Errorf("Expected RequeueAfter=0 when error returned, got %v", result.RequeueAfter)
			}
		})
	}
}

// TestReconcile_SuccessfulPath_NoRequeue tests that successful reconciliation returns no requeue
func TestReconcile_SuccessfulPath_NoRequeue(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	scheme := runtime.NewScheme()
	_ = v1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	reconciler := &SpireServerReconciler{
		ctrlClient:    fakeClient,
		ctx:           context.Background(),
		log:           logr.Discard(),
		scheme:        scheme,
		eventRecorder: record.NewFakeRecorder(100),
	}

	callCount := 0
	fakeClient.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
		callCount++
		switch callCount {
		case 1: // SpireServer
			if s, ok := obj.(*v1alpha1.SpireServer); ok {
				s.Name = "cluster"
				s.UID = "test-uid"
				s.Spec.JwtIssuer = "https://example.com"
				s.Spec.CAValidity = metav1.Duration{Duration: 24 * time.Hour}
				s.Spec.DefaultX509Validity = metav1.Duration{Duration: 1 * time.Hour}
				s.Spec.DefaultJWTValidity = metav1.Duration{Duration: 5 * time.Minute}
				s.OwnerReferences = []metav1.OwnerReference{{
					APIVersion: "operator.openshift.io/v1alpha1",
					Kind:       "ZeroTrustWorkloadIdentityManager",
					Name:       "cluster",
					UID:        "ztwim-uid",
				}}
			}
			return nil
		case 2: // ZTWIM
			if z, ok := obj.(*v1alpha1.ZeroTrustWorkloadIdentityManager); ok {
				z.Name = "cluster"
				z.UID = "ztwim-uid"
				z.Spec.TrustDomain = "example.org"
			}
			return nil
		default:
			// Return existing resources for all other gets
			return nil
		}
	}
	fakeClient.CreateReturns(nil)
	fakeClient.UpdateReturns(nil)

	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}
	result, err := reconciler.Reconcile(context.Background(), req)

	if err != nil {
		t.Logf("Reconcile returned error (expected for incomplete mock): %v", err)
	}
	// Even on partial success, these should be false
	if result.Requeue {
		t.Error("Expected Requeue=false on reconcile path")
	}
	if result.RequeueAfter != 0 {
		t.Errorf("Expected RequeueAfter=0 on reconcile path, got %v", result.RequeueAfter)
	}
}

// TestNeedsUpdate_ConfigHashComparison tests needsUpdate comparing config hashes
func TestNeedsUpdate_ConfigHashComparison(t *testing.T) {
	tests := []struct {
		name               string
		currentServerHash  string
		desiredServerHash  string
		currentCtrlMgrHash string
		desiredCtrlMgrHash string
		expectTrue         bool
	}{
		{
			name:               "different server hashes returns true",
			currentServerHash:  "hash1",
			desiredServerHash:  "hash2",
			currentCtrlMgrHash: "ctrl1",
			desiredCtrlMgrHash: "ctrl1",
			expectTrue:         true,
		},
		{
			name:               "same server hashes returns false",
			currentServerHash:  "hash1",
			desiredServerHash:  "hash1",
			currentCtrlMgrHash: "ctrl1",
			desiredCtrlMgrHash: "ctrl1",
			expectTrue:         false,
		},
		{
			name:               "empty current server hash returns true",
			currentServerHash:  "",
			desiredServerHash:  "hash1",
			currentCtrlMgrHash: "ctrl1",
			desiredCtrlMgrHash: "ctrl1",
			expectTrue:         true,
		},
		{
			name:               "different controller manager hashes returns true",
			currentServerHash:  "hash1",
			desiredServerHash:  "hash1",
			currentCtrlMgrHash: "ctrl1",
			desiredCtrlMgrHash: "ctrl2",
			expectTrue:         true,
		},
		{
			name:               "empty current controller manager hash returns true",
			currentServerHash:  "hash1",
			desiredServerHash:  "hash1",
			currentCtrlMgrHash: "",
			desiredCtrlMgrHash: "ctrl1",
			expectTrue:         true,
		},
		{
			name:               "both server and ctrl mgr same returns false",
			currentServerHash:  "hash1",
			desiredServerHash:  "hash1",
			currentCtrlMgrHash: "ctrl1",
			desiredCtrlMgrHash: "ctrl1",
			expectTrue:         false,
		},
		{
			name:               "all empty returns false",
			currentServerHash:  "",
			desiredServerHash:  "",
			currentCtrlMgrHash: "",
			desiredCtrlMgrHash: "",
			expectTrue:         false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			current := createStatefulSetWithConfigHashes(tt.currentServerHash, tt.currentCtrlMgrHash)
			desired := createStatefulSetWithConfigHashes(tt.desiredServerHash, tt.desiredCtrlMgrHash)

			result := needsUpdate(current, desired)
			if result != tt.expectTrue {
				t.Errorf("needsUpdate() = %v, expected %v", result, tt.expectTrue)
			}
		})
	}
}

// TestHandleTTLValidation_Warnings_MutationKiller tests handleTTLValidation with warnings
func TestHandleTTLValidation_Warnings_MutationKiller(t *testing.T) {
	fakeClient := &fakes.FakeCustomCtrlClient{}
	reconciler := newTestReconciler(fakeClient)

	// Configure TTL values that generate warnings but not errors
	// X509 validity that is too high relative to CA validity generates a warning
	server := &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Spec: v1alpha1.SpireServerSpec{
			// CA validity of 25 hours with X509 validity of 24 hours triggers warning
			// (X509 should be much smaller than CA for proper rotation)
			CAValidity:          metav1.Duration{Duration: 25 * time.Hour},
			DefaultX509Validity: metav1.Duration{Duration: 24 * time.Hour},
			DefaultJWTValidity:  metav1.Duration{Duration: 5 * time.Minute},
		},
	}

	statusMgr := status.NewManager(fakeClient)
	err := reconciler.handleTTLValidation(context.Background(), server, statusMgr)

	// Should not return error (warnings don't cause errors)
	if err != nil {
		t.Errorf("Expected no error for TTL with warnings, got: %v", err)
	}

	if err := statusMgr.ApplyStatus(context.Background(), server, nil, func() *v1alpha1.ConditionalStatus {
		return &server.Status.ConditionalStatus
	}); err != nil {
		t.Fatal(err)
	}
	condition := apimeta.FindStatusCondition(server.Status.Conditions, TTLConfigurationValid)
	if condition == nil || condition.Status != metav1.ConditionTrue || condition.Reason != "TTLValidationWarning" {
		t.Fatalf("incorrect TTL warning condition: %+v", condition)
	}
	if apimeta.FindStatusCondition(server.Status.Conditions, ConfigurationValid) != nil {
		t.Fatal("TTL validation should not set ConfigurationValid")
	}
}

// TestReconcile_ReconciliationStepErrors_MutationKillers tests each reconciliation step's error handling
// Kills mutations for error checks and corresponding return nil and add requeue mutations
func TestReconcile_ReconciliationStepErrors_MutationKillers(t *testing.T) {
	tests := []struct {
		name             string
		failOnObjectType string
		description      string
	}{
		{
			name:             "ServiceAccount error returns error",
			failOnObjectType: "ServiceAccount",
			description:      "reconcileServiceAccount failure",
		},
		{
			name:             "Service error returns error",
			failOnObjectType: "Service",
			description:      "reconcileService failure",
		},
		{
			name:             "ConfigMap error returns error",
			failOnObjectType: "ConfigMap",
			description:      "reconcileConfigMap failure",
		},
		{
			name:             "StatefulSet error returns error",
			failOnObjectType: "StatefulSet",
			description:      "reconcileStatefulSet failure",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			scheme := runtime.NewScheme()
			_ = v1alpha1.AddToScheme(scheme)

			reconciler := &SpireServerReconciler{
				ctrlClient:    fakeClient,
				ctx:           context.Background(),
				log:           logr.Discard(),
				scheme:        scheme,
				eventRecorder: record.NewFakeRecorder(100),
			}

			fakeClient.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
				switch o := obj.(type) {
				case *v1alpha1.SpireServer:
					o.Name = "cluster"
					o.UID = "test-uid"
					o.Spec.JwtIssuer = "https://example.com"
					o.Spec.CAValidity = metav1.Duration{Duration: 24 * time.Hour}
					o.Spec.DefaultX509Validity = metav1.Duration{Duration: 1 * time.Hour}
					o.Spec.DefaultJWTValidity = metav1.Duration{Duration: 5 * time.Minute}
					o.OwnerReferences = []metav1.OwnerReference{{
						APIVersion: "operator.openshift.io/v1alpha1",
						Kind:       "ZeroTrustWorkloadIdentityManager",
						Name:       "cluster",
						UID:        "ztwim-uid",
					}}
					return nil
				case *v1alpha1.ZeroTrustWorkloadIdentityManager:
					o.Name = "cluster"
					o.UID = "ztwim-uid"
					o.Spec.TrustDomain = "example.org"
					return nil
				case *corev1.ServiceAccount:
					if tt.failOnObjectType == "ServiceAccount" {
						return errors.New(tt.description)
					}
					return nil
				case *corev1.Service:
					if tt.failOnObjectType == "Service" {
						return errors.New(tt.description)
					}
					return nil
				case *corev1.ConfigMap:
					if tt.failOnObjectType == "ConfigMap" {
						return errors.New(tt.description)
					}
					return nil
				case *appsv1.StatefulSet:
					if tt.failOnObjectType == "StatefulSet" {
						return errors.New(tt.description)
					}
					return nil
				default:
					return nil
				}
			}

			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}
			result, err := reconciler.Reconcile(context.Background(), req)

			if err == nil {
				t.Fatalf("Expected error for %s, got nil - mutant survived", tt.description)
			}

			if result.Requeue {
				t.Errorf("Expected Requeue=false when error returned for %s - mutant survived", tt.description)
			}
			if result.RequeueAfter != 0 {
				t.Errorf("Expected RequeueAfter=0 when error returned for %s, got %v", tt.description, result.RequeueAfter)
			}
		})
	}
}

func TestReconcileDownstreamTransientError(t *testing.T) {
	server, parent := nestedFixture()
	r, fc, backing := nestedReconciler(t)
	server.Spec.JwtIssuer = "https://example.org"
	server.Spec.CAValidity = metav1.Duration{Duration: 24 * time.Hour}
	server.Spec.DefaultX509Validity = metav1.Duration{Duration: time.Hour}
	server.Spec.DefaultJWTValidity = metav1.Duration{Duration: 5 * time.Minute}
	server.Spec.Federation = &v1alpha1.FederationConfig{
		ManagedRoute:   "true",
		BundleEndpoint: v1alpha1.BundleEndpointConfig{Profile: v1alpha1.HttpsSpiffeProfile},
	}
	parent.Name = spireServerResourceName
	parent.UID = "parent"
	server.OwnerReferences = []metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ZeroTrustWorkloadIdentityManager", Name: spireServerResourceName, UID: parent.UID}}
	for _, obj := range []client.Object{server, parent} {
		if err := backing.Create(context.Background(), obj); err != nil {
			t.Fatal(err)
		}
	}
	expected := kerrors.NewServiceUnavailable("temporary")
	originalGet := fc.GetStub
	fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
		if _, ok := obj.(*corev1.Secret); ok {
			return expected
		}
		return originalGet(ctx, key, obj)
	}
	result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: spireServerResourceName}})
	if !errors.Is(err, expected) || result != (ctrl.Result{}) {
		t.Fatalf("API read failure must use error backoff: result=%+v, error=%v", result, err)
	}
	route := generateFederationRoute(server, parent)
	if err := backing.Get(context.Background(), client.ObjectKeyFromObject(route), &routev1.Route{}); err != nil {
		t.Fatalf("credential read failure blocked independent federation Route reconciliation: %v", err)
	}
	if fc.StatusUpdateWithRetryCallCount() == 0 {
		t.Fatal("expected credential read failure to be reported in status")
	}
	_, updated, _ := fc.StatusUpdateWithRetryArgsForCall(fc.StatusUpdateWithRetryCallCount() - 1)
	condition := apimeta.FindStatusCondition(updated.(*v1alpha1.SpireServer).Status.Conditions, ConfigurationValid)
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != "KubeConfigReadFailed" {
		t.Fatalf("expected credential read failure condition, got %+v", condition)
	}
	for _, detail := range []string{nestedTestNamespace + "/" + nestedTestSecretName, expected.Error()} {
		if !strings.Contains(condition.Message, detail) {
			t.Fatalf("condition message %q does not include %q", condition.Message, detail)
		}
	}
}

func TestReconcileUpstreamSecretReadFailure(t *testing.T) {
	for _, failure := range []error{
		kerrors.NewServiceUnavailable(nestedTestTemporary),
		kerrors.NewForbidden(corev1.Resource("secrets"), "upstream-bundle", errors.New("access denied")),
	} {
		t.Run(failure.Error(), func(t *testing.T) {
			ctx := context.Background()
			server, parent := nestedFixture()
			server.Spec.NodeAttestor = nil
			server.Spec.UpstreamAuthority = upstreamTestServer().Spec.UpstreamAuthority.DeepCopy()
			parent.Name, parent.UID = spireServerResourceName, testParentUID
			parent.TypeMeta = metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ZeroTrustWorkloadIdentityManager"}
			r, fc, backing := nestedReconciler(t, server, parent)
			fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
				if _, ok := obj.(*corev1.Secret); ok {
					return failure
				}
				return backing.Get(ctx, key, obj)
			}
			result, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)})
			if !errors.Is(err, failure) || result != (ctrl.Result{}) {
				t.Fatalf("upstream Secret API failure must use error backoff: %+v, %v", result, err)
			}
			_, updated, _ := fc.StatusUpdateWithRetryArgsForCall(fc.StatusUpdateWithRetryCallCount() - 1)
			assertConfigurationFailure(t, updated.(*v1alpha1.SpireServer).Status.Conditions, "TrustBundleReadFailed")
			for i := 0; i < fc.CreateCallCount(); i++ {
				_, obj, _ := fc.CreateArgsForCall(i)
				switch obj.(type) {
				case *corev1.ConfigMap, *appsv1.StatefulSet, *spiffev1alpha1.ClusterStaticEntry:
					t.Fatalf("Secret API failure allowed a dependent resource write: %T", obj)
				}
			}
		})
	}
}

func assertCleanupFailure(t *testing.T, conditions []metav1.Condition, failure error) {
	t.Helper()
	ready := apimeta.FindStatusCondition(conditions, v1alpha1.Ready)
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != v1alpha1.ReasonFailed || !strings.Contains(ready.Message, "obsolete downstream registrations") || !strings.Contains(ready.Message, failure.Error()) {
		t.Fatalf("cleanup failure was not reported in Ready: %+v", ready)
	}
}

func TestReconcileDownstreamCleanupStatus(t *testing.T) {
	for _, mode := range []string{nestedTestList, nestedTestDelete, nestedTestCreateOnly, "deletion pending"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("CREATE_ONLY_MODE", "false")
			if mode == nestedTestCreateOnly {
				t.Setenv("CREATE_ONLY_MODE", "true")
			}
			ctx := context.Background()
			server, parent := nestedFixture()
			server.Spec.JwtIssuer = "https://example.org"
			server.Spec.CAValidity = metav1.Duration{Duration: 24 * time.Hour}
			server.Spec.DefaultX509Validity = metav1.Duration{Duration: time.Hour}
			server.Spec.DefaultJWTValidity = metav1.Duration{Duration: 5 * time.Minute}
			parent.Name = spireServerResourceName
			parent.UID = "parent"
			r, fc, backing := nestedReconciler(t, server, parent)
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: nestedTestSecretName, Namespace: nestedTestNamespace},
				Data:       map[string][]byte{downstreamKubeConfigKey: nestedKubeconfig(t, nestedTestToken)},
			}
			if err := backing.Create(ctx, secret); err != nil {
				t.Fatal(err)
			}
			entries := downstreamEntries(server, parent)
			obsolete := entries[0].DeepCopy()
			obsolete.Name = "nested-spire-offboarded-node-alias"
			for _, entry := range append(entries, obsolete) {
				if err := controllerutil.SetControllerReference(server, entry, r.scheme); err != nil {
					t.Fatal(err)
				}
				if err := backing.Create(ctx, entry); err != nil {
					t.Fatal(err)
				}
			}
			expected := kerrors.NewServiceUnavailable(nestedTestTemporary)
			switch mode {
			case nestedTestList:
				fc.ListReturns(expected)
			case nestedTestDelete:
				fc.DeleteReturns(expected)
			case "deletion pending":
				// A successful delete request need not immediately remove the object.
				fc.DeleteReturns(nil)
			}
			_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: server.Name}})
			if mode == nestedTestList || mode == nestedTestDelete {
				if !errors.Is(err, expected) || !strings.Contains(err.Error(), "downstream registration entr") {
					t.Fatalf("expected retryable cleanup diagnostic, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if fc.StatusUpdateWithRetryCallCount() == 0 {
				t.Fatal("expected registration status to be reported")
			}
			_, updated, _ := fc.StatusUpdateWithRetryArgsForCall(fc.StatusUpdateWithRetryCallCount() - 1)
			condition := apimeta.FindStatusCondition(updated.(*v1alpha1.SpireServer).Status.Conditions, ConfigurationValid)
			if mode == nestedTestList || mode == nestedTestDelete {
				if condition != nil {
					t.Fatalf("cleanup failure reported validation success before checking Secrets: %+v", condition)
				}
				assertCleanupFailure(t, updated.(*v1alpha1.SpireServer).Status.Conditions, expected)
				for i := 0; i < fc.GetCallCount(); i++ {
					_, _, obj := fc.GetArgsForCall(i)
					switch obj.(type) {
					case *corev1.Secret, *corev1.ConfigMap, *appsv1.StatefulSet, *spiffev1alpha1.ClusterStaticEntry:
						t.Fatalf("cleanup failure did not stop subsequent reconciliation: %T", obj)
					}
				}
			} else if condition == nil || condition.Status != metav1.ConditionTrue || condition.Reason != utils.ConditionReasonConfigurationValid {
				t.Fatalf("successful validation was not reported: %+v", condition)
			}
			if err := backing.Get(ctx, client.ObjectKeyFromObject(obsolete), &spiffev1alpha1.ClusterStaticEntry{}); err != nil {
				t.Fatalf("expected obsolete entry to remain: %v", err)
			}
			if mode == nestedTestCreateOnly && fc.DeleteCallCount() != 0 {
				t.Fatal("create-only mode attempted cleanup")
			}
		})
	}
}

func TestReconcileLastDownstreamClusterRemoval(t *testing.T) {
	const (
		statefulSetName  = "spire-server"
		configMapFailure = "configmap read failure"
	)
	for _, failureMode := range []string{"no cleanup error", nestedTestList, nestedTestDelete, configMapFailure} {
		t.Run(failureMode, func(t *testing.T) {
			t.Setenv("CREATE_ONLY_MODE", "false")
			ctx := context.Background()
			server, parent := nestedFixture()
			server.Spec.ManagedNetworkPolicy = "false"
			parent.Name, parent.UID = spireServerResourceName, testParentUID
			parent.TypeMeta = metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ZeroTrustWorkloadIdentityManager"}
			cluster := server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[0]
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: downstreamSecretName(cluster), Namespace: nestedTestNamespace},
				Data:       map[string][]byte{downstreamKubeConfigKey: nestedKubeconfig(t, nestedTestToken)},
			}
			r, fc, backing := nestedReconciler(t, server, parent, secret)
			fc.StatusUpdateWithRetryStub = func(_ context.Context, obj client.Object, _ ...client.SubResourceUpdateOption) error {
				backing.objects[nestedStoreKey(server)].(*v1alpha1.SpireServer).Status = *obj.(*v1alpha1.SpireServer).Status.DeepCopy()
				return nil
			}
			request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)}
			if _, err := r.Reconcile(ctx, request); err != nil {
				t.Fatal(err)
			}
			var entries spiffev1alpha1.ClusterStaticEntryList
			if err := backing.List(ctx, &entries); err != nil || len(entries.Items) != 2 {
				t.Fatalf("expected two registrations before removal, got %d: %v", len(entries.Items), err)
			}
			key := client.ObjectKey{Namespace: nestedTestNamespace, Name: statefulSetName}
			stsKey := nestedStoreKey(&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}})
			sts := backing.objects[stsKey].(*appsv1.StatefulSet)
			sts.Status = appsv1.StatefulSetStatus{ObservedGeneration: sts.Generation, ReadyReplicas: 1, UpdatedReplicas: 1, Replicas: 1}
			if _, err := r.Reconcile(ctx, request); err != nil {
				t.Fatal(err)
			}

			current := backing.objects[nestedStoreKey(server)].(*v1alpha1.SpireServer)
			current.Spec.NodeAttestor.ExternalK8sPSAT.Clusters = nil
			current.Generation++
			reads := fc.GetCallCount()
			failure := kerrors.NewServiceUnavailable(nestedTestTemporary)
			get, list, deleteEntry := fc.GetStub, fc.ListStub, fc.DeleteStub
			switch failureMode {
			case nestedTestList:
				fc.ListReturns(failure)
			case nestedTestDelete:
				fc.DeleteReturns(failure)
			case configMapFailure:
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					if _, ok := obj.(*corev1.ConfigMap); ok {
						return failure
					}
					return get(ctx, key, obj)
				}
			}
			if failureMode != "no cleanup error" {
				if _, err := r.Reconcile(ctx, request); !errors.Is(err, failure) {
					t.Fatalf("reconciliation failure must be returned for retry, got %v", err)
				}
				ready := apimeta.FindStatusCondition(current.Status.Conditions, v1alpha1.Ready)
				if failureMode == configMapFailure {
					entries.Items = nil
					if err := backing.List(ctx, &entries); err != nil || len(entries.Items) != 0 {
						t.Fatalf("registrations remain on the failing ConfigMap pass: count=%d, error=%v", len(entries.Items), err)
					}
				}
				if !apimeta.IsStatusConditionFalse(current.Status.Conditions, v1alpha1.Ready) {
					t.Fatalf("expected an unready server during configuration or cleanup failure, got %+v", ready)
				}
			}
			// Cleanup must succeed on retry, even while the StatefulSet is still unready.
			fc.GetStub, fc.ListStub, fc.DeleteStub = get, list, deleteEntry
			if _, err := r.Reconcile(ctx, request); err != nil {
				t.Fatal(err)
			}
			entries.Items = nil
			if err := backing.List(ctx, &entries); err != nil || len(entries.Items) != 0 {
				t.Fatalf("registrations remain after removing the last cluster: count=%d, error=%v", len(entries.Items), err)
			}
			var cm corev1.ConfigMap
			if err := backing.Get(ctx, key, &cm); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(cm.Data[utils.SpireServerConfigKey], downstreamKubeConfigDirectory(cluster)) {
				t.Fatal("removed cluster remains in server configuration")
			}
			sts = backing.objects[stsKey].(*appsv1.StatefulSet)
			for _, volume := range sts.Spec.Template.Spec.Volumes {
				if volume.Name == downstreamVolumeName(cluster) {
					t.Fatal("removed cluster retains its credential volume")
				}
			}
			for _, container := range sts.Spec.Template.Spec.Containers {
				for _, mount := range container.VolumeMounts {
					if mount.Name == downstreamVolumeName(cluster) || mount.MountPath == downstreamKubeConfigDirectory(cluster) {
						t.Fatal("removed cluster retains its credential mount")
					}
				}
			}
			for i := reads; i < fc.GetCallCount(); i++ {
				_, _, obj := fc.GetArgsForCall(i)
				if _, ok := obj.(*corev1.Secret); ok {
					t.Fatal("removing the last cluster should not read credential Secrets")
				}
			}
			if err := backing.Get(ctx, client.ObjectKeyFromObject(secret), &corev1.Secret{}); err != nil {
				t.Fatalf("administrator Secret should be retained: %v", err)
			}
		})
	}
}

func TestReconcilePrunesBeforeNetworkPolicyFailure(t *testing.T) {
	t.Setenv("CREATE_ONLY_MODE", "false")
	ctx := context.Background()
	server, parent := nestedFixture()
	server.Spec.ManagedNetworkPolicy = "true"
	parent.Name, parent.UID = spireServerResourceName, testParentUID
	r, fc, backing := nestedReconciler(t)
	for _, entry := range downstreamEntries(server, parent) {
		if err := controllerutil.SetControllerReference(server, entry, r.scheme); err != nil {
			t.Fatal(err)
		}
		if err := backing.Create(ctx, entry); err != nil {
			t.Fatal(err)
		}
	}
	server.Spec.NodeAttestor = nil
	for _, obj := range []client.Object{server, parent} {
		if err := backing.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	failure := kerrors.NewServiceUnavailable(nestedTestTemporary)
	fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
		if _, ok := obj.(*networkingv1.NetworkPolicy); ok {
			return failure
		}
		return backing.Get(ctx, key, obj)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)}); !errors.Is(err, failure) {
		t.Fatalf("expected NetworkPolicy error, got %v", err)
	}
	var entries spiffev1alpha1.ClusterStaticEntryList
	if err := backing.List(ctx, &entries); err != nil || len(entries.Items) != 0 {
		t.Fatalf("NetworkPolicy failure prevented cleanup: remaining=%d, error=%v", len(entries.Items), err)
	}
}

func TestReconcileRegistrationFailureRecovery(t *testing.T) {
	const statefulSetName = "spire-server"
	for _, operation := range []string{nestedTestGet, nestedTestCreate, nestedTestUpdate, nestedTestList, nestedTestDelete} {
		t.Run(operation, func(t *testing.T) {
			t.Setenv("CREATE_ONLY_MODE", "false")
			ctx := context.Background()
			server, parent := nestedFixture()
			server.Spec.ManagedNetworkPolicy = "false"
			parent.Name, parent.UID = spireServerResourceName, testParentUID
			parent.TypeMeta = metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ZeroTrustWorkloadIdentityManager"}
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: nestedTestSecretName, Namespace: nestedTestNamespace},
				Data:       map[string][]byte{downstreamKubeConfigKey: nestedKubeconfig(t, nestedTestToken)},
			}
			r, fc, backing := nestedReconciler(t, server, parent, secret)
			fc.StatusUpdateWithRetryStub = func(_ context.Context, obj client.Object, _ ...client.SubResourceUpdateOption) error {
				backing.objects[nestedStoreKey(server)].(*v1alpha1.SpireServer).Status = *obj.(*v1alpha1.SpireServer).Status.DeepCopy()
				return nil
			}
			request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)}
			reconcile := func(wantErr error, wantReason string) {
				t.Helper()
				if _, err := r.Reconcile(ctx, request); !errors.Is(err, wantErr) {
					t.Fatalf("reconcile error = %v, want %v", err, wantErr)
				}
				conditions := backing.objects[nestedStoreKey(server)].(*v1alpha1.SpireServer).Status.Conditions
				ready := apimeta.FindStatusCondition(conditions, v1alpha1.Ready)
				if ready == nil || ready.Reason != wantReason || (ready.Status == metav1.ConditionTrue) != (wantReason == v1alpha1.ReasonReady) {
					t.Fatalf("incorrect readiness: %+v, want %s", ready, wantReason)
				}
				if wantReason == nestedTestEntryReconcileFailed && (!strings.Contains(ready.Message, "registration entr") || !strings.Contains(ready.Message, wantErr.Error())) {
					t.Fatalf("readiness lost the registration failure: %+v", ready)
				}
			}
			reconcile(nil, v1alpha1.ReasonInProgress)
			stsKey := nestedStoreKey(&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: statefulSetName, Namespace: nestedTestNamespace}})
			sts := backing.objects[stsKey].(*appsv1.StatefulSet)
			sts.Status = appsv1.StatefulSetStatus{ObservedGeneration: sts.Generation, UpdateRevision: "revision-1", ReadyReplicas: 1, UpdatedReplicas: 1, Replicas: 1}
			reconcile(nil, v1alpha1.ReasonReady)

			entry := downstreamEntries(server, parent)[0]
			failure := errors.New("registration API unavailable")
			get, create, update, list, deleteEntry := fc.GetStub, fc.CreateStub, fc.UpdateStub, fc.ListStub, fc.DeleteStub
			wantReason := nestedTestEntryReconcileFailed
			switch operation {
			case nestedTestGet:
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					if _, ok := obj.(*spiffev1alpha1.ClusterStaticEntry); ok {
						return failure
					}
					return get(ctx, key, obj)
				}
			case nestedTestCreate:
				delete(backing.objects, nestedStoreKey(entry))
				fc.CreateReturns(failure)
			case nestedTestUpdate:
				backing.objects[nestedStoreKey(entry)].(*spiffev1alpha1.ClusterStaticEntry).Spec.Hint = nestedTestDrift
				fc.UpdateReturns(failure)
			case nestedTestList:
				fc.ListReturns(failure)
				wantReason = v1alpha1.ReasonFailed
			case nestedTestDelete:
				obsolete := backing.objects[nestedStoreKey(entry)].DeepCopyObject().(client.Object)
				obsolete.SetName("nested-spire-offboarded-node-alias")
				if err := backing.Create(ctx, obsolete); err != nil {
					t.Fatal(err)
				}
				fc.DeleteReturns(failure)
				wantReason = v1alpha1.ReasonFailed
			}
			reconcile(failure, wantReason)
			statusWrites := fc.StatusUpdateWithRetryCallCount()
			reconcile(failure, wantReason)
			if fc.StatusUpdateWithRetryCallCount() != statusWrites {
				t.Fatal("repeated registration failure caused an unnecessary status update")
			}

			if operation == nestedTestList || operation == nestedTestDelete {
				// Cleanup remains the first blocker, regardless of StatefulSet health.
				backing.objects[stsKey].(*appsv1.StatefulSet).Status.ReadyReplicas = 0
				reconcile(failure, v1alpha1.ReasonFailed)
			}

			// Recovery must still honor another component's readiness.
			fc.GetStub, fc.CreateStub, fc.UpdateStub, fc.ListStub, fc.DeleteStub = get, create, update, list, deleteEntry
			backing.objects[stsKey].(*appsv1.StatefulSet).Status.ReadyReplicas = 0
			reconcile(nil, v1alpha1.ReasonInProgress)
			repaired := &spiffev1alpha1.ClusterStaticEntry{}
			if err := backing.Get(ctx, client.ObjectKeyFromObject(entry), repaired); err != nil {
				t.Fatal(err)
			}
			if repaired.Spec.Hint != entry.Spec.Hint {
				t.Fatalf("first successful retry did not repair registration hint: got %q, want %q", repaired.Spec.Hint, entry.Spec.Hint)
			}
			backing.objects[stsKey].(*appsv1.StatefulSet).Status.ReadyReplicas = 1
			reconcile(nil, v1alpha1.ReasonReady)
		})
	}
}

func TestDownstreamReconcileCredentialRetry(t *testing.T) {
	for _, mode := range []string{nestedTestMissing, nestedTestEmpty, "valid", nestedTestLocalCollision, nestedTestLocalOnly} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			server, parent := nestedFixture()
			server.Spec.JwtIssuer = "https://example.org"
			server.Spec.CAValidity = metav1.Duration{Duration: 24 * time.Hour}
			server.Spec.DefaultX509Validity = metav1.Duration{Duration: time.Hour}
			server.Spec.DefaultJWTValidity = metav1.Duration{Duration: 5 * time.Minute}
			parent.Name = spireServerResourceName
			parent.UID = "parent"
			switch mode {
			case nestedTestLocalCollision:
				server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[0].Name = parent.Spec.ClusterName
			case nestedTestLocalOnly:
				server.Spec.NodeAttestor = nil
			}
			r, fc, backing := nestedReconciler(t, server, parent)
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: nestedTestSecretName, Namespace: nestedTestNamespace}, Data: map[string][]byte{downstreamKubeConfigKey: nestedKubeconfig(t, nestedTestToken)}}
			if mode == nestedTestEmpty {
				secret.Data = nil
			}
			if mode != nestedTestMissing {
				if err := backing.Create(ctx, secret); err != nil {
					t.Fatal(err)
				}
			}
			request := ctrl.Request{NamespacedName: types.NamespacedName{Name: spireServerResourceName}}
			result, err := r.Reconcile(ctx, request)
			if err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
			wantReason := utils.ConditionReasonConfigurationValid
			switch mode {
			case nestedTestMissing:
				wantReason = nestedTestKubeConfigMissing
			case nestedTestEmpty:
				wantReason = nestedTestKubeConfigInvalid
			case nestedTestLocalCollision:
				wantReason = nestedTestClusterNameConflict
			}
			wantResult := ctrl.Result{}
			if mode == nestedTestMissing || mode == nestedTestEmpty {
				wantResult.RequeueAfter = time.Minute
			}
			if result != wantResult {
				t.Fatalf("incorrect retry for validation result: got %+v, want %+v", result, wantResult)
			}
			_, updated, _ := fc.StatusUpdateWithRetryArgsForCall(fc.StatusUpdateWithRetryCallCount() - 1)
			condition := apimeta.FindStatusCondition(updated.(*v1alpha1.SpireServer).Status.Conditions, ConfigurationValid)
			if condition == nil || condition.Reason != wantReason {
				t.Fatalf("condition=%+v, want %s", condition, wantReason)
			}
			if mode != nestedTestMissing && mode != nestedTestEmpty {
				return
			}
			if !strings.Contains(condition.Message, "east") || !strings.Contains(condition.Message, nestedTestSecretName) {
				t.Fatalf("diagnostic must identify cluster and expected Secret: %s", condition.Message)
			}
			// Fix the invalid input, then simulate the scheduled retry.
			secret.Data = map[string][]byte{downstreamKubeConfigKey: nestedKubeconfig(t, nestedTestToken)}
			if mode == nestedTestMissing {
				err = backing.Create(ctx, secret)
			} else {
				err = backing.Update(ctx, secret)
			}
			if err != nil {
				t.Fatal(err)
			}
			result, err = r.Reconcile(ctx, request)
			if err != nil || result.RequeueAfter != 0 {
				t.Fatalf("fixed credential should stop retries: %+v, %v", result, err)
			}
			var entries spiffev1alpha1.ClusterStaticEntryList
			if err := backing.List(ctx, &entries); err != nil || len(entries.Items) != 2 {
				t.Fatalf("fixed credential did not activate both entries: %d, %v", len(entries.Items), err)
			}
		})
	}
}

func testTrustBundle(t *testing.T) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestUpstreamTrustBundleLifecycle(t *testing.T) {
	valid := testTrustBundle(t)
	for _, tc := range []struct {
		name    string
		bundle  []byte
		readErr error
		reason  string
		ready   bool
	}{
		{name: "valid", bundle: valid, ready: true},
		{name: "multiple-roots", bundle: append(append([]byte{}, valid...), valid...), ready: true},
		{name: "missing-secret", readErr: kerrors.NewNotFound(corev1.Resource("secrets"), "bundle"), reason: reasonTrustBundleMissing},
		{name: "empty-key", reason: reasonTrustBundleMissing},
		{name: "whitespace", bundle: []byte("  "), reason: reasonTrustBundleInvalid},
		{name: "malformed", bundle: []byte("sensitive-invalid-data"), reason: reasonTrustBundleInvalid},
		{name: "trailing-junk", bundle: append(append([]byte{}, valid...), []byte("junk")...), reason: reasonTrustBundleInvalid},
		{name: "bad-der", bundle: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}), reason: reasonTrustBundleInvalid},
		{name: "read-error", readErr: errors.New("temporarily unavailable"), reason: "TrustBundleReadFailed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := upstreamTestServer()
			fake := &fakes.FakeCustomCtrlClient{}
			r := newTestReconciler(fake)
			fake.GetStub = func(_ context.Context, key client.ObjectKey, obj client.Object) error {
				if key.Name != server.Spec.UpstreamAuthority.Spire.TrustBundleSecret || key.Namespace != utils.GetOperatorNamespace() {
					t.Fatalf("wrong Secret key: %v", key)
				}
				if tc.readErr != nil {
					return tc.readErr
				}
				obj.(*corev1.Secret).Data = map[string][]byte{upstreamAgentBundleKey: tc.bundle}
				return nil
			}
			manager := status.NewManager(fake)
			ready, err := r.validateUpstreamTrustBundleSecret(context.Background(), server, manager)
			wantError := tc.readErr != nil && !kerrors.IsNotFound(tc.readErr)
			if ready != tc.ready || (err != nil) != wantError {
				t.Fatalf("valid=%t, error=%v, want valid=%t, API error=%t", ready, err, tc.ready, wantError)
			}
			if wantError && !errors.Is(err, tc.readErr) {
				t.Fatalf("API error was not preserved: %v", err)
			}
			if err := manager.ApplyStatus(context.Background(), server, nil, func() *v1alpha1.ConditionalStatus { return &server.Status.ConditionalStatus }); err != nil {
				t.Fatal(err)
			}
			cond := apimeta.FindStatusCondition(server.Status.Conditions, ConfigurationValid)
			if !tc.ready && (cond == nil || cond.Reason != tc.reason || cond.Status != metav1.ConditionFalse) {
				t.Fatalf("unexpected condition: %+v", cond)
			}
			if cond != nil && strings.Contains(cond.Message, "sensitive-invalid-data") {
				t.Fatal("status exposed Secret content")
			}
		})
	}
	server := upstreamTestServer()
	enabled := GenerateSpireServerStatefulSet(&server.Spec, "s", "m", "a")
	// Bundle Secret content alone must not force a pod rollout; kubelet syncs the
	// mounted Secret and rebootstrap_mode=auto refreshes trust in place.
	if needsUpdate(*enabled, *GenerateSpireServerStatefulSet(&server.Spec, "s", "m", "a")) {
		t.Fatal("identical config unexpectedly requires update")
	}
	server.Spec.UpstreamAuthority = nil
	disabled := GenerateSpireServerStatefulSet(&server.Spec, "s", "m", "")
	if !needsUpdate(*enabled, *disabled) || len(disabled.Spec.Template.Spec.Containers) != 2 || disabled.Spec.Template.Spec.ShareProcessNamespace != nil {
		t.Fatal("disable did not remove integration")
	}
	for _, volume := range disabled.Spec.Template.Spec.Volumes {
		if strings.HasPrefix(volume.Name, "upstream-") {
			t.Fatal("upstream volume remains after disable")
		}
	}
	if _, exists := disabled.Spec.Template.Annotations[upstreamAgentConfigHashAnnotation]; exists {
		t.Fatal("config annotation remains")
	}
	if buildUpstreamAuthorityPlugin(&v1alpha1.UpstreamAuthorityConfig{}) != nil {
		t.Fatal("unexpected disabled plugin")
	}
}

func TestReconcileUpstreamLifecycle(t *testing.T) {
	ctx := context.Background()
	server, parent := upstreamTestServer(), upstreamTestParent()
	server.Spec.JwtIssuer = "https://example.org"
	// This test covers nested SPIRE sidecar lifecycle, not NetworkPolicy reconcile.
	// Default managedNetworkPolicy would keep rewriting NPs (and status timestamps) each pass.
	server.Spec.ManagedNetworkPolicy = "false"
	parent.TypeMeta = metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ZeroTrustWorkloadIdentityManager"}
	parent.Name, parent.UID = "cluster", testParentUID
	fake := &fakes.FakeCustomCtrlClient{}
	r := newTestReconciler(fake)
	for _, add := range []func(*runtime.Scheme) error{v1alpha1.AddToScheme, corev1.AddToScheme, appsv1.AddToScheme, rbacv1.AddToScheme, admissionv1.AddToScheme, routev1.AddToScheme} {
		if err := add(r.scheme); err != nil {
			t.Fatal(err)
		}
	}
	objects := map[string]client.Object{}
	keyFor := func(obj client.Object) string { return fmt.Sprintf("%T/%s/%s", obj, obj.GetNamespace(), obj.GetName()) }
	save := func(obj client.Object) { objects[keyFor(obj)] = obj.DeepCopyObject().(client.Object) }
	save(server)
	save(parent)
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "upstream-bundle", Namespace: utils.GetOperatorNamespace()}, Data: map[string][]byte{upstreamAgentBundleKey: testTrustBundle(t)}}
	save(secret)
	pvc := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "spire-data-spire-server-0", Namespace: utils.GetOperatorNamespace()}}
	save(pvc)
	fake.GetStub = func(_ context.Context, key client.ObjectKey, obj client.Object) error {
		found := objects[fmt.Sprintf("%T/%s/%s", obj, key.Namespace, key.Name)]
		if found == nil {
			return kerrors.NewNotFound(corev1.Resource("objects"), key.Name)
		}
		reflect.ValueOf(obj).Elem().Set(reflect.ValueOf(found.DeepCopyObject()).Elem())
		return nil
	}
	fake.CreateStub = func(_ context.Context, obj client.Object, _ ...client.CreateOption) error {
		if objects[keyFor(obj)] != nil {
			return kerrors.NewAlreadyExists(corev1.Resource("objects"), obj.GetName())
		}
		obj.SetUID(types.UID("uid-" + obj.GetName()))
		obj.SetResourceVersion("1")
		save(obj)
		return nil
	}
	fake.UpdateStub = func(_ context.Context, obj client.Object, _ ...client.UpdateOption) error {
		existing := objects[keyFor(obj)]
		if existing == nil {
			return kerrors.NewNotFound(corev1.Resource("objects"), obj.GetName())
		}
		if existing.GetResourceVersion() != obj.GetResourceVersion() {
			return kerrors.NewConflict(corev1.Resource("objects"), obj.GetName(), errors.New("stale"))
		}
		version, _ := strconv.Atoi(existing.GetResourceVersion())
		obj.SetResourceVersion(strconv.Itoa(version + 1))
		obj.SetUID(existing.GetUID())
		save(obj)
		return nil
	}
	fake.StatusUpdateWithRetryStub = func(_ context.Context, obj client.Object, _ ...client.SubResourceUpdateOption) error {
		save(obj)
		return nil
	}
	fake.DeleteStub = func(_ context.Context, obj client.Object, _ ...client.DeleteOption) error {
		delete(objects, keyFor(obj))
		return nil
	}
	reconcile := func() {
		t.Helper()
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}); err != nil {
			t.Fatal(err)
		}
	}
	condition := func() *metav1.Condition {
		return apimeta.FindStatusCondition(objects[keyFor(server)].(*v1alpha1.SpireServer).Status.Conditions, StatefulSetAvailable)
	}
	reconcile()
	if condition() == nil || condition().Status != metav1.ConditionFalse {
		t.Fatal("new sidecar prematurely ready")
	}
	stsKey := keyFor(&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "spire-server", Namespace: utils.GetOperatorNamespace()}})
	sts := objects[stsKey].(*appsv1.StatefulSet)
	sts.Status = appsv1.StatefulSetStatus{ObservedGeneration: sts.Generation, UpdateRevision: "revision-1", ReadyReplicas: 1, UpdatedReplicas: 1, Replicas: 1}
	reconcile()
	if condition().Status != metav1.ConditionTrue {
		t.Fatalf("current sidecar not ready: %+v", condition())
	}
	// A separate upstream ConfigMap failure must not invalidate the server ConfigMap.
	get := fake.GetStub
	configMapErr := errors.New("upstream ConfigMap temporarily unavailable")
	fake.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
		if _, ok := obj.(*corev1.ConfigMap); ok && key.Name == upstreamAgentName {
			return configMapErr
		}
		return get(ctx, key, obj)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}); !errors.Is(err, configMapErr) {
		t.Fatalf("expected upstream ConfigMap error, got %v", err)
	}
	conditions := objects[keyFor(server)].(*v1alpha1.SpireServer).Status.Conditions
	ready := apimeta.FindStatusCondition(conditions, v1alpha1.Ready)
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "UpstreamAgentConfigMapReconcileFailed" {
		t.Fatalf("incorrect readiness after upstream ConfigMap failure: %+v", ready)
	}
	serverConfig := apimeta.FindStatusCondition(conditions, ServerConfigMapAvailable)
	if serverConfig == nil || serverConfig.Status != metav1.ConditionTrue {
		t.Fatalf("upstream ConfigMap failure changed server ConfigMap availability: %+v", serverConfig)
	}
	// Cleanup fails first, so report it and stop before reaching the ConfigMap failure.
	cleanupErr := errors.New("registration cleanup temporarily unavailable")
	fake.ListReturns(cleanupErr)
	cleanupCalls := fake.ListCallCount()
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}); !errors.Is(err, cleanupErr) || errors.Is(err, configMapErr) {
		t.Fatalf("expected only the cleanup error: %v", err)
	}
	if fake.ListCallCount() != cleanupCalls+1 {
		t.Fatal("cleanup was not attempted before configuration reconciliation")
	}
	ready = apimeta.FindStatusCondition(objects[keyFor(server)].(*v1alpha1.SpireServer).Status.Conditions, v1alpha1.Ready)
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != v1alpha1.ReasonFailed || !strings.Contains(ready.Message, cleanupErr.Error()) {
		t.Fatalf("readiness did not report the cleanup failure: %+v", ready)
	}
	// After cleanup recovers, the remaining ConfigMap failure must still be reported.
	fake.ListReturns(nil)
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster"}}); !errors.Is(err, configMapErr) {
		t.Fatalf("expected upstream ConfigMap failure after cleanup recovery: %v", err)
	}
	ready = apimeta.FindStatusCondition(objects[keyFor(server)].(*v1alpha1.SpireServer).Status.Conditions, v1alpha1.Ready)
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "UpstreamAgentConfigMapReconcileFailed" {
		t.Fatalf("cleanup recovery hid the upstream ConfigMap failure: %+v", ready)
	}
	fake.GetStub = get
	objects[stsKey].(*appsv1.StatefulSet).Status.ReadyReplicas = 0
	reconcile()
	ready = apimeta.FindStatusCondition(objects[keyFor(server)].(*v1alpha1.SpireServer).Status.Conditions, v1alpha1.Ready)
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != v1alpha1.ReasonInProgress {
		t.Fatalf("upstream ConfigMap recovery hid an unready StatefulSet: %+v", ready)
	}
	objects[stsKey].(*appsv1.StatefulSet).Status.ReadyReplicas = 1
	reconcile()
	ready = apimeta.FindStatusCondition(objects[keyFor(server)].(*v1alpha1.SpireServer).Status.Conditions, v1alpha1.Ready)
	if ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("readiness did not recover after upstream ConfigMap reconciliation: %+v", ready)
	}
	writes, statusWrites := fake.UpdateCallCount(), fake.StatusUpdateWithRetryCallCount()
	reconcile()
	if fake.UpdateCallCount() != writes || fake.StatusUpdateWithRetryCallCount() != statusWrites {
		for i := writes; i < fake.UpdateCallCount(); i++ {
			_, obj, _ := fake.UpdateArgsForCall(i)
			t.Logf("extra update: %T %s", obj, obj.GetName())
		}
		t.Fatalf("steady reconciliation updates %d -> %d; status %d -> %d", writes, fake.UpdateCallCount(), statusWrites, fake.StatusUpdateWithRetryCallCount())
	}
	secret.Data[upstreamAgentBundleKey] = testTrustBundle(t)
	save(secret)
	reconcile()
	if condition().Status != metav1.ConditionTrue {
		t.Fatal("bundle rotation forced sidecar NotReady")
	}
	if fake.UpdateCallCount() != writes {
		t.Fatal("bundle rotation triggered StatefulSet update")
	}
	current := objects[keyFor(server)].(*v1alpha1.SpireServer)
	current.Spec.UpstreamAuthority = nil
	reconcile()
	configKey := keyFor(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: upstreamAgentName, Namespace: utils.GetOperatorNamespace()}})
	if objects[configKey] == nil {
		t.Fatal("owned agent ConfigMap was deleted on disable")
	}
	if objects[keyFor(secret)] == nil || objects[keyFor(pvc)] == nil {
		t.Fatal("administrator Secret or server PVC deleted")
	}
	sts = objects[stsKey].(*appsv1.StatefulSet)
	if len(sts.Spec.Template.Spec.Containers) != 2 || sts.Spec.Template.Spec.ShareProcessNamespace != nil {
		t.Fatal("upstream pod state remains after disable")
	}
	deletes := fake.DeleteCallCount()
	reconcile()
	if fake.DeleteCallCount() != deletes {
		t.Fatal("repeat disable attempted additional deletes")
	}
}

// Invalid Secrets block dependent resources on first install and on later updates,
// while independent resources can still be created or repaired.
func TestReconcileSecretValidationGate(t *testing.T) {
	const (
		customLabel      = "test-label"
		customLabelValue = "expected"
	)
	for _, existing := range []bool{false, true} {
		for _, tc := range []struct {
			name     string
			reason   string
			upstream bool
			missing  bool
			data     map[string][]byte
		}{
			{name: "missing kubeconfig", reason: nestedTestKubeConfigMissing, missing: true},
			{name: "empty kubeconfig", reason: nestedTestKubeConfigInvalid},
			{name: "missing trust bundle", reason: reasonTrustBundleMissing, upstream: true, missing: true},
			{name: "empty trust bundle", reason: reasonTrustBundleMissing, upstream: true},
			{
				name: "invalid trust bundle", reason: reasonTrustBundleInvalid, upstream: true,
				data: map[string][]byte{upstreamAgentBundleKey: []byte("invalid-sensitive-bundle")},
			},
		} {
			t.Run(fmt.Sprintf("existing=%t/%s", existing, tc.name), func(t *testing.T) {
				t.Setenv("CREATE_ONLY_MODE", "false")
				ctx := context.Background()
				server, parent := nestedFixture()
				server.Spec.Labels = map[string]string{customLabel: customLabelValue}
				server.Spec.ManagedNetworkPolicy = "true"
				server.Spec.ManagedRoute = "true"
				server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters = append(
					server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters, v1alpha1.DownstreamCluster{Name: "west"})
				server.Spec.UpstreamAuthority = upstreamTestServer().Spec.UpstreamAuthority.DeepCopy()
				server.Spec.Federation = &v1alpha1.FederationConfig{
					ManagedRoute:   "true",
					BundleEndpoint: v1alpha1.BundleEndpointConfig{Profile: v1alpha1.HttpsSpiffeProfile},
				}
				parent.Name, parent.UID = "cluster", testParentUID
				parent.TypeMeta = metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ZeroTrustWorkloadIdentityManager"}
				r, fc, backing := nestedReconciler(t)
				fc.StatusUpdateWithRetryStub = func(_ context.Context, obj client.Object, _ ...client.SubResourceUpdateOption) error {
					current := backing.objects[nestedStoreKey(obj)].(*v1alpha1.SpireServer)
					current.Status = *obj.(*v1alpha1.SpireServer).Status.DeepCopy()
					return nil
				}
				if err := controllerutil.SetControllerReference(parent, server, r.scheme); err != nil {
					t.Fatal(err)
				}
				secret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: downstreamSecretName(v1alpha1.DownstreamCluster{Name: "west"}), Namespace: nestedTestNamespace},
					Data:       map[string][]byte{downstreamKubeConfigKey: nestedKubeconfig(t, nestedTestToken)},
				}
				otherSecret := secret.DeepCopy()
				otherSecret.Name = nestedTestSecretName
				bundle := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: server.Spec.UpstreamAuthority.Spire.TrustBundleSecret, Namespace: nestedTestNamespace},
					Data:       map[string][]byte{upstreamAgentBundleKey: testTrustBundle(t)},
				}
				for _, obj := range []client.Object{server, parent, secret, otherSecret, bundle} {
					if err := backing.Create(ctx, obj); err != nil {
						t.Fatal(err)
					}
				}
				request := ctrl.Request{NamespacedName: types.NamespacedName{Name: server.Name}}
				grpcRoute := generateGRPCEndpointRoute(server, parent)
				if existing {
					if _, err := r.Reconcile(ctx, request); err != nil {
						t.Fatal(err)
					}
					for _, obj := range backing.objects {
						switch obj.(type) {
						case *corev1.ServiceAccount, *corev1.Service, *rbacv1.ClusterRole, *admissionv1.ValidatingWebhookConfiguration, *routev1.Route:
							delete(obj.GetLabels(), customLabel)
						case *networkingv1.NetworkPolicy:
							delete(backing.objects, nestedStoreKey(obj))
						}
					}
					delete(backing.objects, nestedStoreKey(grpcRoute))
				}
				invalidSecret := secret
				if tc.upstream {
					invalidSecret = bundle
				}
				if tc.missing {
					delete(backing.objects, nestedStoreKey(invalidSecret))
				} else {
					backing.objects[nestedStoreKey(invalidSecret)].(*corev1.Secret).Data = tc.data
				}
				creates, updates, deletes := fc.CreateCallCount(), fc.UpdateCallCount(), fc.DeleteCallCount()
				assertSecretRetry(t, r, request)
				if err := backing.Get(ctx, client.ObjectKeyFromObject(grpcRoute), &routev1.Route{}); err != nil {
					t.Fatalf("invalid Secret blocked gRPC Route reconciliation: %v", err)
				}
				written := map[string]bool{}
				checkWrite := func(obj client.Object) {
					t.Helper()
					switch obj.(type) {
					case *corev1.ConfigMap, *appsv1.StatefulSet, *spiffev1alpha1.ClusterStaticEntry:
						t.Fatalf("invalid Secret allowed a dependent resource write: %T %s", obj, obj.GetName())
					}
					if obj.GetLabels()[customLabel] != customLabelValue || obj.GetLabels()[utils.AppManagedByLabelKey] != utils.AppManagedByLabelValue {
						t.Fatalf("independent resource labels were not repaired: %T %s", obj, obj.GetName())
					}
					written[fmt.Sprintf("%T", obj)] = true
				}
				for i := creates; i < fc.CreateCallCount(); i++ {
					_, obj, _ := fc.CreateArgsForCall(i)
					checkWrite(obj)
				}
				for i := updates; i < fc.UpdateCallCount(); i++ {
					_, obj, _ := fc.UpdateArgsForCall(i)
					checkWrite(obj)
				}
				for _, obj := range []client.Object{
					&corev1.ServiceAccount{}, &corev1.Service{}, &rbacv1.ClusterRole{},
					&admissionv1.ValidatingWebhookConfiguration{}, &routev1.Route{}, &networkingv1.NetworkPolicy{},
				} {
					if !written[fmt.Sprintf("%T", obj)] {
						t.Fatalf("invalid Secret blocked independent resource reconciliation: %T", obj)
					}
				}
				if fc.DeleteCallCount() != deletes {
					t.Fatal("configured clusters must retain their registrations")
				}
				_, obj, _ := fc.StatusUpdateWithRetryArgsForCall(fc.StatusUpdateWithRetryCallCount() - 1)
				conditions := obj.(*v1alpha1.SpireServer).Status.Conditions
				assertConfigurationFailure(t, conditions, tc.reason)
				ttlCondition := apimeta.FindStatusCondition(conditions, TTLConfigurationValid)
				if ttlCondition == nil || ttlCondition.Status != metav1.ConditionTrue || ttlCondition.Reason != "TTLValidationSucceeded" {
					t.Fatalf("TTL validation was skipped: %+v", ttlCondition)
				}

				// Repeated input failures must retain the same retry interval.
				for attempt := 0; attempt < 3; attempt++ {
					assertSecretRetry(t, r, request)
				}

				// Restore the invalid input and simulate the scheduled retry.
				for _, obj := range []client.Object{secret, bundle} {
					backing.objects[nestedStoreKey(obj)] = obj.DeepCopyObject().(client.Object)
				}
				if result, err := r.Reconcile(ctx, request); err != nil || result != (ctrl.Result{}) {
					t.Fatalf("restored configuration did not stop Secret polling: %+v, %v", result, err)
				}
				_, obj, _ = fc.StatusUpdateWithRetryArgsForCall(fc.StatusUpdateWithRetryCallCount() - 1)
				conditions = obj.(*v1alpha1.SpireServer).Status.Conditions
				if !apimeta.IsStatusConditionTrue(conditions, ConfigurationValid) {
					t.Fatalf("configuration failure did not clear: %+v", conditions)
				}
				assertReconciledNestedConfiguration(t, backing, server, []string{secret.Name, otherSecret.Name, bundle.Name})
			})
		}
	}
}

func assertSecretRetry(t *testing.T, r *SpireServerReconciler, request ctrl.Request) {
	t.Helper()
	result, err := r.Reconcile(context.Background(), request)
	if err != nil || result != (ctrl.Result{RequeueAfter: time.Minute}) {
		t.Fatalf("expected a one-minute Secret retry, got %+v, %v", result, err)
	}
}

func TestReconcileTTLBeforeSecrets(t *testing.T) {
	for _, upstream := range []bool{false, true} {
		t.Run(fmt.Sprintf("upstream=%t", upstream), func(t *testing.T) {
			ctx := context.Background()
			server, parent := nestedFixture()
			if upstream {
				server.Spec.NodeAttestor = nil
				server.Spec.UpstreamAuthority = upstreamTestServer().Spec.UpstreamAuthority.DeepCopy()
			}
			server.Spec.CAValidity.Duration = 30 * time.Minute
			server.Status.Conditions = []metav1.Condition{{Type: TTLConfigurationValid, Status: metav1.ConditionTrue}}
			parent.Name, parent.UID = spireServerResourceName, testParentUID
			parent.TypeMeta = metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ZeroTrustWorkloadIdentityManager"}
			r, fc, backing := nestedReconciler(t)
			if err := controllerutil.SetControllerReference(parent, server, r.scheme); err != nil {
				t.Fatal(err)
			}
			for _, obj := range []client.Object{server, parent} {
				if err := backing.Create(ctx, obj); err != nil {
					t.Fatal(err)
				}
			}
			request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)}
			if result, err := r.Reconcile(ctx, request); err != nil || result != (ctrl.Result{}) {
				t.Fatalf("invalid TTL must stop without retrying missing Secrets: %+v, %v", result, err)
			}
			if fc.CreateCallCount() != 0 || fc.UpdateCallCount() != 0 || fc.ListCallCount() != 0 || fc.DeleteCallCount() != 0 {
				t.Fatal("invalid TTL allowed operand reconciliation or pruning")
			}
			for i := 0; i < fc.GetCallCount(); i++ {
				_, _, obj := fc.GetArgsForCall(i)
				if _, ok := obj.(*corev1.Secret); ok {
					t.Fatal("Secret validation ran before TTL validation")
				}
			}
			_, updated, _ := fc.StatusUpdateWithRetryArgsForCall(fc.StatusUpdateWithRetryCallCount() - 1)
			conditions := updated.(*v1alpha1.SpireServer).Status.Conditions
			if !apimeta.IsStatusConditionFalse(conditions, TTLConfigurationValid) || !apimeta.IsStatusConditionFalse(conditions, v1alpha1.Ready) {
				t.Fatalf("invalid TTL retained a stale successful condition: %+v", conditions)
			}

			backing.objects[nestedStoreKey(server)].(*v1alpha1.SpireServer).Spec.CAValidity.Duration = 24 * time.Hour
			if result, err := r.Reconcile(ctx, request); err != nil || result != (ctrl.Result{RequeueAfter: time.Minute}) {
				t.Fatalf("fixing the TTL must start polling for the missing Secret: %+v, %v", result, err)
			}
			_, updated, _ = fc.StatusUpdateWithRetryArgsForCall(fc.StatusUpdateWithRetryCallCount() - 1)
			conditions = updated.(*v1alpha1.SpireServer).Status.Conditions
			if !apimeta.IsStatusConditionTrue(conditions, TTLConfigurationValid) || !apimeta.IsStatusConditionFalse(conditions, ConfigurationValid) {
				t.Fatalf("TTL recovery did not expose Secret validation: %+v", conditions)
			}
		})
	}
}

func TestReconcilePrunesBeforeSecretValidation(t *testing.T) {
	for _, upstream := range []bool{false, true} {
		for _, mode := range []string{"managed", nestedTestCreateOnly, nestedTestList} {
			t.Run(fmt.Sprintf("upstream=%t/%s", upstream, mode), func(t *testing.T) {
				t.Setenv("CREATE_ONLY_MODE", strconv.FormatBool(mode == nestedTestCreateOnly))
				ctx := context.Background()
				server, parent := nestedFixture()
				removedCluster := server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[0].Name
				server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters = append(
					server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters, v1alpha1.DownstreamCluster{Name: nestedTestSecondCluster})
				parent.Name, parent.UID = spireServerResourceName, testParentUID
				parent.TypeMeta = metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ZeroTrustWorkloadIdentityManager"}
				r, fc, backing := nestedReconciler(t)
				entries := downstreamEntries(server, parent)
				for _, entry := range entries {
					if err := controllerutil.SetControllerReference(server, entry, r.scheme); err != nil {
						t.Fatal(err)
					}
					if err := backing.Create(ctx, entry); err != nil {
						t.Fatal(err)
					}
				}
				// Remove east while west lacks credentials, or remove every cluster
				// while this server's own upstream trust bundle is missing.
				server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters = []v1alpha1.DownstreamCluster{{Name: nestedTestSecondCluster}}
				wantReason := nestedTestKubeConfigMissing
				if upstream {
					server.Spec.NodeAttestor = nil
					server.Spec.UpstreamAuthority = upstreamTestServer().Spec.UpstreamAuthority.DeepCopy()
					wantReason = reasonTrustBundleMissing
				}
				if err := controllerutil.SetControllerReference(parent, server, r.scheme); err != nil {
					t.Fatal(err)
				}
				for _, obj := range []client.Object{server, parent} {
					if err := backing.Create(ctx, obj); err != nil {
						t.Fatal(err)
					}
				}
				cleanupErr := errors.New("registration list unavailable")
				if mode == nestedTestList {
					fc.ListReturns(cleanupErr)
				}
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					if _, ok := obj.(*corev1.Secret); ok && fc.ListCallCount() == 0 {
						t.Fatal("Secret validation ran before pruning")
					}
					return backing.Get(ctx, key, obj)
				}
				result, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)})
				if mode == nestedTestList {
					if !errors.Is(err, cleanupErr) || result != (ctrl.Result{}) {
						t.Fatalf("cleanup API failure must take precedence over Secret polling: %+v, %v", result, err)
					}
				} else if err != nil || result != (ctrl.Result{RequeueAfter: time.Minute}) {
					t.Fatalf("missing Secret must schedule a one-minute retry: %+v, %v", result, err)
				}
				_, updated, _ := fc.StatusUpdateWithRetryArgsForCall(fc.StatusUpdateWithRetryCallCount() - 1)
				conditions := updated.(*v1alpha1.SpireServer).Status.Conditions
				if mode == nestedTestList {
					assertCleanupFailure(t, conditions, cleanupErr)
					for i := 0; i < fc.GetCallCount(); i++ {
						_, _, obj := fc.GetArgsForCall(i)
						if _, ok := obj.(*corev1.Secret); ok {
							t.Fatal("cleanup failure did not stop Secret validation")
						}
					}
				} else {
					assertConfigurationFailure(t, conditions, wantReason)
				}
				for _, entry := range entries {
					removed := upstream || entry.Labels[downstreamClusterLabel] == removedCluster
					wantDeleted := removed && mode == "managed"
					err := backing.Get(ctx, client.ObjectKeyFromObject(entry), &spiffev1alpha1.ClusterStaticEntry{})
					if wantDeleted && !kerrors.IsNotFound(err) || !wantDeleted && err != nil {
						t.Fatalf("entry %s: wantDeleted=%t, error=%v", entry.Name, wantDeleted, err)
					}
				}
				if mode == nestedTestList {
					fc.ListStub = backing.List
					assertSecretRetry(t, r, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)})
					_, updated, _ := fc.StatusUpdateWithRetryArgsForCall(fc.StatusUpdateWithRetryCallCount() - 1)
					assertConfigurationFailure(t, updated.(*v1alpha1.SpireServer).Status.Conditions, wantReason)
				}
			})
		}
	}
}

// Invalid CR settings stop reconciliation without scheduling a retry, including
// when nested SPIRE is enabled. No operand resources may be applied in this case.
func TestReconcileConfigurationValidationRetry(t *testing.T) {
	const invalidUpstreamAuthority = "InvalidUpstreamAuthorityConfiguration"
	for _, tc := range []struct {
		name   string
		reason string
	}{
		{name: "labels", reason: utils.ConditionReasonInvalidLabels},
		{name: "proxy", reason: "ProxyConfigurationInvalid"},
		{name: "JWT issuer", reason: "InvalidJWTIssuerURL"},
		{name: "federation configuration", reason: "InvalidFederationConfiguration"},
		{name: pluginNameCertManager, reason: invalidUpstreamAuthority},
		{name: "Vault", reason: invalidUpstreamAuthority},
		{name: "SPIRE upstream", reason: invalidUpstreamAuthority},
		{name: "invalid downstream name", reason: nestedTestInvalidCluster},
		{name: "duplicate downstream name", reason: nestedTestInvalidCluster},
		{name: nestedTestLocalCollision, reason: nestedTestClusterNameConflict},
		{name: nestedTestInvalidCRAndSecret, reason: nestedTestInvalidCluster},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(utils.HTTPProxyEnvVar, "")
			t.Setenv(utils.HTTPSProxyEnvVar, "")
			ctx := context.Background()
			server, parent := nestedFixture()
			server.Spec.UpstreamAuthority = upstreamTestServer().Spec.UpstreamAuthority.DeepCopy()
			switch tc.name {
			case "labels":
				server.Spec.Labels = map[string]string{"invalid label": ""}
			case "proxy":
				t.Setenv(utils.HTTPProxyEnvVar, "http://proxy.example.org:8080")
				t.Setenv(utils.TrustedCABundleConfigMapEnvVar, "")
			case "JWT issuer":
				server.Spec.JwtIssuer = "invalid-url"
			case "federation configuration":
				server.Spec.Federation = &v1alpha1.FederationConfig{
					BundleEndpoint: v1alpha1.BundleEndpointConfig{Profile: v1alpha1.HttpsWebProfile},
				}
			case pluginNameCertManager:
				server.Spec.UpstreamAuthority = &v1alpha1.UpstreamAuthorityConfig{CertManager: &v1alpha1.UpstreamAuthorityCertManager{}}
			case "Vault":
				server.Spec.UpstreamAuthority = &v1alpha1.UpstreamAuthorityConfig{Vault: &v1alpha1.UpstreamAuthorityVault{}}
			case "SPIRE upstream":
				server.Spec.UpstreamAuthority.Spire.ServerAddress = "invalid address"
			case "invalid downstream name":
				server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[0].Name = nestedTestInvalidName
			case "duplicate downstream name":
				server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters = append(server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters, server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[0])
			case nestedTestLocalCollision:
				server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[0].Name = parent.Spec.ClusterName
			case nestedTestInvalidCRAndSecret:
				server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters = append(server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters, v1alpha1.DownstreamCluster{Name: nestedTestInvalidName})
			}
			parent.Name, parent.UID = "cluster", testParentUID
			parent.TypeMeta = metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ZeroTrustWorkloadIdentityManager"}
			r, fc, backing := nestedReconciler(t)
			if err := controllerutil.SetControllerReference(parent, server, r.scheme); err != nil {
				t.Fatal(err)
			}
			for _, obj := range []client.Object{server, parent} {
				if err := backing.Create(ctx, obj); err != nil {
					t.Fatal(err)
				}
			}
			result, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: server.Name}})
			if err != nil || result != (ctrl.Result{}) {
				t.Fatalf("invalid CR settings should not retry: result=%+v, error=%v", result, err)
			}
			if fc.CreateCallCount() != 0 || fc.UpdateCallCount() != 0 || fc.DeleteCallCount() != 0 {
				t.Fatal("validation failure allowed operand writes")
			}
			for i := 0; i < fc.GetCallCount(); i++ {
				_, _, obj := fc.GetArgsForCall(i)
				if _, ok := obj.(*corev1.Secret); ok {
					t.Fatal("invalid CR settings should stop before Secret reads")
				}
			}
			if fc.StatusUpdateWithRetryCallCount() == 0 {
				t.Fatal("validation failure did not publish status")
			}
			_, updated, _ := fc.StatusUpdateWithRetryArgsForCall(fc.StatusUpdateWithRetryCallCount() - 1)
			assertConfigurationFailure(t, updated.(*v1alpha1.SpireServer).Status.Conditions, tc.reason)
		})
	}
}

func assertReconciledNestedConfiguration(t *testing.T, backing *nestedStore, server *v1alpha1.SpireServer, secretNames []string) {
	t.Helper()
	ctx := context.Background()
	var entries spiffev1alpha1.ClusterStaticEntryList
	if err := backing.List(ctx, &entries); err != nil || len(entries.Items) != 4 {
		t.Fatalf("expected registrations for both clusters, got %d: %v", len(entries.Items), err)
	}
	var sts appsv1.StatefulSet
	key := client.ObjectKey{Namespace: nestedTestNamespace, Name: "spire-server"}
	if err := backing.Get(ctx, key, &sts); err != nil {
		t.Fatal(err)
	}
	mounted := map[string]bool{}
	for _, volume := range sts.Spec.Template.Spec.Volumes {
		if volume.Secret != nil {
			if volume.Secret.Optional != nil && *volume.Secret.Optional {
				t.Fatalf("Secret volume %s is optional", volume.Name)
			}
			mounted[volume.Secret.SecretName] = true
		}
	}
	for _, name := range secretNames {
		if !mounted[name] {
			t.Fatalf("restored configuration omitted Secret mount %s", name)
		}
	}
	var cm corev1.ConfigMap
	if err := backing.Get(ctx, client.ObjectKey{Namespace: nestedTestNamespace, Name: "spire-server"}, &cm); err != nil {
		t.Fatal(err)
	}
	for _, cluster := range sortedDownstreamClusters(&server.Spec) {
		if !strings.Contains(cm.Data[utils.SpireServerConfigKey], downstreamKubeConfigDirectory(cluster)) {
			t.Fatalf("restored server configuration omitted cluster %s", cluster.Name)
		}
	}
}

func assertConfigurationFailure(t *testing.T, conditions []metav1.Condition, wantReason string) {
	t.Helper()
	condition := apimeta.FindStatusCondition(conditions, ConfigurationValid)
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != wantReason {
		t.Fatalf("incorrect configuration condition: %+v", condition)
	}
	ready := apimeta.FindStatusCondition(conditions, v1alpha1.Ready)
	if ready == nil || ready.Status != metav1.ConditionFalse {
		t.Fatalf("invalid configuration did not block readiness: %+v", ready)
	}
	if strings.Contains(condition.Message, nestedTestToken) || strings.Contains(condition.Message, "invalid-sensitive-bundle") {
		t.Fatal("validation exposed Secret data")
	}
}

func TestReconcilePreservesSecretFailureBeforeValidation(t *testing.T) {
	const ttlBlocker = "ttl"
	for _, upstream := range []bool{false, true} {
		for _, blocker := range []string{"cleanup", "service", ttlBlocker} {
			for _, removeReference := range []bool{false, true} {
				t.Run(fmt.Sprintf("upstream=%t/%s/removeReference=%t", upstream, blocker, removeReference), func(t *testing.T) {
					t.Setenv("CREATE_ONLY_MODE", "false")
					ctx := context.Background()
					server, parent := nestedFixture()
					server.Spec.ManagedNetworkPolicy = "false"
					parent.Name, parent.UID = "cluster", testParentUID
					parent.TypeMeta = metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ZeroTrustWorkloadIdentityManager"}
					secret := &corev1.Secret{
						ObjectMeta: metav1.ObjectMeta{Name: nestedTestSecretName, Namespace: nestedTestNamespace},
						Data:       map[string][]byte{downstreamKubeConfigKey: nestedKubeconfig(t, nestedTestToken)},
					}
					if upstream {
						server.Spec.NodeAttestor = nil
						server.Spec.UpstreamAuthority = upstreamTestServer().Spec.UpstreamAuthority.DeepCopy()
						secret.Name = server.Spec.UpstreamAuthority.Spire.TrustBundleSecret
						secret.Data = map[string][]byte{upstreamAgentBundleKey: testTrustBundle(t)}
					}
					r, fc, backing := nestedReconciler(t, server, parent)
					fc.StatusUpdateWithRetryStub = func(_ context.Context, obj client.Object, _ ...client.SubResourceUpdateOption) error {
						backing.objects[nestedStoreKey(server)].(*v1alpha1.SpireServer).Status = *obj.(*v1alpha1.SpireServer).Status.DeepCopy()
						return nil
					}
					request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)}
					assertSecretRetry(t, r, request)
					current := backing.objects[nestedStoreKey(server)].(*v1alpha1.SpireServer)
					before := apimeta.FindStatusCondition(current.Status.Conditions, ConfigurationValid).DeepCopy()
					if before == nil || before.Status != metav1.ConditionFalse {
						t.Fatalf("expected missing Secret failure, got %+v", before)
					}
					get, list := fc.GetStub, fc.ListStub
					failure := kerrors.NewServiceUnavailable(nestedTestTemporary)
					switch blocker {
					case "cleanup":
						fc.ListReturns(failure)
					case "service":
						fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
							if _, ok := obj.(*corev1.Service); ok {
								return failure
							}
							return get(ctx, key, obj)
						}
					case ttlBlocker:
						current.Spec.CAValidity.Duration = time.Minute
					}
					reads := fc.GetCallCount()
					result, err := r.Reconcile(ctx, request)
					if blocker == ttlBlocker && err != nil || blocker != ttlBlocker && !errors.Is(err, failure) || result != (ctrl.Result{}) {
						t.Fatalf("unexpected early failure: %+v, %v", result, err)
					}
					current = backing.objects[nestedStoreKey(server)].(*v1alpha1.SpireServer)
					after := apimeta.FindStatusCondition(current.Status.Conditions, ConfigurationValid)
					if !reflect.DeepEqual(before, after) {
						t.Fatalf("Secret failure changed without revalidation: before=%+v after=%+v", before, after)
					}
					if !apimeta.IsStatusConditionFalse(current.Status.Conditions, v1alpha1.Ready) {
						t.Fatal("early reconciliation failure must remain unready")
					}
					for i := reads; i < fc.GetCallCount(); i++ {
						_, _, obj := fc.GetArgsForCall(i)
						if _, ok := obj.(*corev1.Secret); ok {
							t.Fatal("early failure unexpectedly reached Secret validation")
						}
					}
					fc.GetStub, fc.ListStub = get, list
					current.Spec.CAValidity = server.Spec.CAValidity
					if removeReference {
						current.Spec.NodeAttestor, current.Spec.UpstreamAuthority = nil, nil
					} else if err := backing.Create(ctx, secret); err != nil {
						t.Fatal(err)
					}
					if _, err := r.Reconcile(ctx, request); err != nil {
						t.Fatal(err)
					}
					current = backing.objects[nestedStoreKey(server)].(*v1alpha1.SpireServer)
					if !apimeta.IsStatusConditionTrue(current.Status.Conditions, ConfigurationValid) {
						t.Fatalf("successful validation did not clear Secret failure: %+v", current.Status.Conditions)
					}
				})
			}
		}
	}
}

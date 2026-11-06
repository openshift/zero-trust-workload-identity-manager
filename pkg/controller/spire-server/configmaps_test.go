package spire_server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	configv1 "github.com/openshift/api/config/v1"
	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/client/fakes"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/status"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestGenerateSpireServerConfigMap(t *testing.T) {
	validConfig := createValidConfig()

	validZTWIM := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			BundleConfigMap: "spire-bundle",
		},
	}

	tests := []struct {
		name        string
		config      *v1alpha1.SpireServerSpec
		ztwim       *v1alpha1.ZeroTrustWorkloadIdentityManager
		expectError bool
		errorMsg    string
	}{
		{
			name:        "Valid config",
			config:      validConfig,
			ztwim:       validZTWIM,
			expectError: false,
		},
		{
			name:        "Nil config",
			config:      nil,
			ztwim:       validZTWIM,
			expectError: true,
			errorMsg:    "config is nil",
		},
		{
			name: "Empty trust domain",
			config: &v1alpha1.SpireServerSpec{
				Datastore: v1alpha1.DataStore{
					ConnectionString: "postgresql://postgres:password@postgres:5432/spire",
					DatabaseType:     "postgres",
				},
			},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
					TrustDomain:     "",
					BundleConfigMap: "spire-bundle",
				},
			},
			expectError: true,
			errorMsg:    "trust_domain is empty",
		},
		{
			name: "Empty bundle configmap",
			config: &v1alpha1.SpireServerSpec{
				Datastore: v1alpha1.DataStore{
					ConnectionString: "postgresql://postgres:password@postgres:5432/spire",
					DatabaseType:     "postgres",
				},
			},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
					TrustDomain:     "example.org",
					BundleConfigMap: "",
				},
			},
			expectError: true,
			errorMsg:    "bundle configmap is empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cm, err := generateSpireServerConfigMap(tt.config, tt.ztwim, nil)

			// Check error expectations
			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error containing %q, got nil", tt.errorMsg)
				} else if !strings.Contains(err.Error(), tt.errorMsg) {
					t.Errorf("Expected error containing %q, got %q", tt.errorMsg, err.Error())
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			// Verify ConfigMap
			if cm.Name != "spire-server" {
				t.Errorf("Expected name 'spire-server', got %q", cm.Name)
			}

			if cm.Namespace != utils.GetOperatorNamespace() {
				t.Errorf("Expected namespace %q, got %q", utils.GetOperatorNamespace(), cm.Namespace)
			}

			// Check labels - now using standardized labeling
			expectedLabels := utils.SpireServerLabels(tt.config.Labels)
			for k, v := range expectedLabels {
				if cm.Labels[k] != v {
					t.Errorf("Expected label %q to be %q, got %q", k, v, cm.Labels[k])
				}
			}

			// Check custom labels
			if tt.config != nil {
				for key, value := range tt.config.Labels {
					if cm.Labels[key] != value {
						t.Errorf("Expected label %q to be %q, got %q", key, value, cm.Labels[key])
					}
				}
			}

			// Verify config data exists
			configData, exists := cm.Data[utils.SpireServerConfigKey]
			if !exists {
				t.Fatal("Expected server.conf data to exist in ConfigMap")
			}

			// Validate JSON
			var configMap map[string]interface{}
			if err := json.Unmarshal([]byte(configData), &configMap); err != nil {
				t.Fatalf("Failed to unmarshal server.conf JSON: %v", err)
			}

			// Verify expected trust domain
			serverConfig, ok := configMap["server"].(map[string]interface{})
			if !ok {
				t.Fatal("Failed to get server section from config")
			}

			if td, ok := serverConfig["trust_domain"].(string); !ok || td != tt.ztwim.Spec.TrustDomain {
				t.Errorf("Expected trust_domain %q, got %v", tt.ztwim.Spec.TrustDomain, td)
			}
		})
	}
}

func TestGenerateServerConfMap(t *testing.T) {
	validConfig := createValidConfig()

	validZTWIM := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			BundleConfigMap: "spire-bundle",
		},
	}

	confMap := generateServerConfMap(validConfig, validZTWIM, nil)

	// Test server section
	server, ok := confMap["server"].(map[string]interface{})
	if !ok {
		t.Fatal("Failed to get server section")
	}

	if server["trust_domain"] != validZTWIM.Spec.TrustDomain {
		t.Errorf("Expected trust_domain %q, got %v", validZTWIM.Spec.TrustDomain, server["trust_domain"])
	}

	if server["jwt_issuer"] != validConfig.JwtIssuer {
		t.Errorf("Expected jwt_issuer %q, got %v", validConfig.JwtIssuer, server["jwt_issuer"])
	}

	// Test CA TTL (direct comparison of metav1.Duration objects)
	if server["ca_ttl"] != validConfig.CAValidity {
		t.Errorf("Expected ca_ttl %v, got %v", validConfig.CAValidity, server["ca_ttl"])
	}

	// Test default X509 SVID TTL (direct comparison of metav1.Duration objects)
	if server["default_x509_svid_ttl"] != validConfig.DefaultX509Validity {
		t.Errorf("Expected default_x509_svid_ttl %v, got %v", validConfig.DefaultX509Validity, server["default_x509_svid_ttl"])
	}

	// Test default JWT SVID TTL (direct comparison of metav1.Duration objects)
	if server["default_jwt_svid_ttl"] != validConfig.DefaultJWTValidity {
		t.Errorf("Expected default_jwt_svid_ttl %v, got %v", validConfig.DefaultJWTValidity, server["default_jwt_svid_ttl"])
	}

	// Test CA subject
	caSubjects, ok := server["ca_subject"].([]map[string]interface{})
	if !ok || len(caSubjects) == 0 {
		t.Fatal("Failed to get CA subject")
	}

	caSubject := caSubjects[0]
	if caSubject["common_name"] != validConfig.CASubject.CommonName {
		t.Errorf("Expected common_name %q, got %v", validConfig.CASubject.CommonName, caSubject["common_name"])
	}

	// Test plugins section
	plugins, ok := confMap["plugins"].(map[string]interface{})
	if !ok {
		t.Fatal("Failed to get plugins section")
	}

	// Test DataStore plugin
	dataStore, ok := plugins["DataStore"].([]map[string]interface{})
	if !ok || len(dataStore) == 0 {
		t.Fatal("Failed to get DataStore plugin")
	}

	sqlPlugin := dataStore[0]["sql"].(map[string]interface{})
	pluginData := sqlPlugin["plugin_data"].(map[string]interface{})

	if pluginData["connection_string"] != validConfig.Datastore.ConnectionString {
		t.Errorf("Expected connection_string %q, got %v",
			validConfig.Datastore.ConnectionString,
			pluginData["connection_string"])
	}

	if pluginData["database_type"] != validConfig.Datastore.DatabaseType {
		t.Errorf("Expected database_type %q, got %v",
			validConfig.Datastore.DatabaseType,
			pluginData["database_type"])
	}

	// Test Notifier plugin
	notifier, ok := plugins["Notifier"].([]map[string]interface{})
	if !ok || len(notifier) == 0 {
		t.Fatal("Failed to get Notifier plugin")
	}

	k8sBundle := notifier[0]["k8sbundle"].(map[string]interface{})
	bundleData := k8sBundle["plugin_data"].(map[string]interface{})

	if bundleData["config_map"] != validZTWIM.Spec.BundleConfigMap {
		t.Errorf("Expected config_map %q, got %v",
			validZTWIM.Spec.BundleConfigMap,
			bundleData["config_map"])
	}

	if bundleData["namespace"] != utils.GetOperatorNamespace() {
		t.Errorf("Expected namespace %q, got %v",
			utils.GetOperatorNamespace(),
			bundleData["namespace"])
	}
}

func TestGenerateServerConfMapTTLFields(t *testing.T) {
	tests := []struct {
		name                 string
		caValidityDuration   string
		defaultX509Duration  string
		defaultJWTDuration   string
		expectedCAValidity   metav1.Duration
		expectedX509Validity metav1.Duration
		expectedJWTValidity  metav1.Duration
	}{
		{
			name:                 "Custom TTL values",
			caValidityDuration:   "48h",
			defaultX509Duration:  "2h",
			defaultJWTDuration:   "30m",
			expectedCAValidity:   metav1.Duration{Duration: mustParseDuration("48h")},
			expectedX509Validity: metav1.Duration{Duration: mustParseDuration("2h")},
			expectedJWTValidity:  metav1.Duration{Duration: mustParseDuration("30m")},
		},
		{
			name:                 "Default TTL values",
			caValidityDuration:   "24h",
			defaultX509Duration:  "1h",
			defaultJWTDuration:   "10m",
			expectedCAValidity:   metav1.Duration{Duration: mustParseDuration("24h")},
			expectedX509Validity: metav1.Duration{Duration: mustParseDuration("1h")},
			expectedJWTValidity:  metav1.Duration{Duration: mustParseDuration("10m")},
		},
		{
			name:                 "Short TTL values",
			caValidityDuration:   "1h",
			defaultX509Duration:  "15m",
			defaultJWTDuration:   "5m",
			expectedCAValidity:   metav1.Duration{Duration: mustParseDuration("1h")},
			expectedX509Validity: metav1.Duration{Duration: mustParseDuration("15m")},
			expectedJWTValidity:  metav1.Duration{Duration: mustParseDuration("5m")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := createValidConfig()
			config.CAValidity = tt.expectedCAValidity
			config.DefaultX509Validity = tt.expectedX509Validity
			config.DefaultJWTValidity = tt.expectedJWTValidity

			validZTWIM := &v1alpha1.ZeroTrustWorkloadIdentityManager{
				Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
					TrustDomain:     "example.org",
					BundleConfigMap: "spire-bundle",
				},
			}

			confMap := generateServerConfMap(config, validZTWIM, nil)

			server, ok := confMap["server"].(map[string]interface{})
			if !ok {
				t.Fatal("Failed to get server section")
			}

			// Test CA TTL (direct comparison of metav1.Duration objects)
			if server["ca_ttl"] != config.CAValidity {
				t.Errorf("Expected ca_ttl %v, got %v", config.CAValidity, server["ca_ttl"])
			}

			// Test default X509 SVID TTL (direct comparison of metav1.Duration objects)
			if server["default_x509_svid_ttl"] != config.DefaultX509Validity {
				t.Errorf("Expected default_x509_svid_ttl %v, got %v", config.DefaultX509Validity, server["default_x509_svid_ttl"])
			}

			// Test default JWT SVID TTL (direct comparison of metav1.Duration objects)
			if server["default_jwt_svid_ttl"] != config.DefaultJWTValidity {
				t.Errorf("Expected default_jwt_svid_ttl %v, got %v", config.DefaultJWTValidity, server["default_jwt_svid_ttl"])
			}
		})
	}
}

func TestGenerateSpireServerConfigMapWithTTLFields(t *testing.T) {
	// Test that the new TTL fields are properly included in the generated ConfigMap
	config := createValidConfig()
	config.CAValidity = metav1.Duration{Duration: mustParseDuration("48h")}
	config.DefaultX509Validity = metav1.Duration{Duration: mustParseDuration("2h")}
	config.DefaultJWTValidity = metav1.Duration{Duration: mustParseDuration("15m")}

	validZTWIM := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			BundleConfigMap: "spire-bundle",
		},
	}

	cm, err := generateSpireServerConfigMap(config, validZTWIM, nil)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	// Verify config data exists
	configData, exists := cm.Data[utils.SpireServerConfigKey]
	if !exists {
		t.Fatal("Expected server.conf data to exist in ConfigMap")
	}

	// Validate JSON
	var configMap map[string]interface{}
	if err := json.Unmarshal([]byte(configData), &configMap); err != nil {
		t.Fatalf("Failed to unmarshal server.conf JSON: %v", err)
	}

	// Verify server section contains TTL fields
	serverConfig, ok := configMap["server"].(map[string]interface{})
	if !ok {
		t.Fatal("Failed to get server section from config")
	}

	// Check CA TTL is properly set (JSON marshaling converts Duration to string)
	if caValidity, ok := serverConfig["ca_ttl"].(string); !ok {
		t.Errorf("Expected ca_ttl to be a string, got %T", serverConfig["ca_ttl"])
	} else if caValidity != config.CAValidity.Duration.String() {
		t.Errorf("Expected ca_ttl %v, got %v", config.CAValidity.Duration.String(), caValidity)
	}

	// Check X509 TTL is properly set (JSON marshaling converts Duration to string)
	if x509Validity, ok := serverConfig["default_x509_svid_ttl"].(string); !ok {
		t.Errorf("Expected default_x509_svid_ttl to be a string, got %T", serverConfig["default_x509_svid_ttl"])
	} else if x509Validity != config.DefaultX509Validity.Duration.String() {
		t.Errorf("Expected default_x509_svid_ttl %v, got %v", config.DefaultX509Validity.Duration.String(), x509Validity)
	}

	// Check JWT TTL is properly set (JSON marshaling converts Duration to string)
	if jwtValidity, ok := serverConfig["default_jwt_svid_ttl"].(string); !ok {
		t.Errorf("Expected default_jwt_svid_ttl to be a string, got %T", serverConfig["default_jwt_svid_ttl"])
	} else if jwtValidity != config.DefaultJWTValidity.Duration.String() {
		t.Errorf("Expected default_jwt_svid_ttl %v, got %v", config.DefaultJWTValidity.Duration.String(), jwtValidity)
	}
}

func TestMarshalToJSON(t *testing.T) {
	testMap := map[string]interface{}{
		"key1": "value1",
		"key2": 123,
		"key3": map[string]interface{}{
			"nested": "value",
		},
	}

	jsonBytes, err := marshalToJSON(testMap)
	if err != nil {
		t.Fatalf("Failed to marshal to JSON: %v", err)
	}

	// Check that result is valid JSON
	var result map[string]interface{}
	if err := json.Unmarshal(jsonBytes, &result); err != nil {
		t.Fatalf("Result is not valid JSON: %v", err)
	}

	// Check indentation
	jsonStr := string(jsonBytes)
	if !strings.Contains(jsonStr, "  \"key1\"") {
		t.Errorf("JSON is not properly indented with two spaces")
	}

	// Validate content
	if result["key1"] != "value1" || result["key2"].(float64) != 123 {
		t.Errorf("JSON content does not match input map")
	}

	nested, ok := result["key3"].(map[string]interface{})
	if !ok || nested["nested"] != "value" {
		t.Errorf("Nested JSON content does not match input map")
	}
}

func TestGenerateConfigHashFromString(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:  "Basic string",
			input: "test string",
			// Pre-computed SHA256 hash for "test string"
			expected: "d5579c46dfcc7f18207013e65b44e4cb4e2c2298f4ac457ba8f82743f31e930b",
		},
		{
			name:  "String with whitespace to trim",
			input: "  test string  \n",
			// Should be the same as above after trimming
			expected: "d5579c46dfcc7f18207013e65b44e4cb4e2c2298f4ac457ba8f82743f31e930b",
		},
		{
			name:  "Empty string",
			input: "",
			// SHA256 hash of empty string
			expected: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			name:  "String with only whitespace",
			input: "  \n  \t  ",
			// Should be the same as empty string after trimming
			expected: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := generateConfigHashFromString(tt.input)
			if result != tt.expected {
				t.Errorf("Expected hash %q, got %q", tt.expected, result)
			}
		})
	}
}

func TestGenerateConfigHash(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		expected string
	}{
		{
			name:  "Basic string as bytes",
			input: []byte("test string"),
			// Pre-computed SHA256 hash for "test string"
			expected: "d5579c46dfcc7f18207013e65b44e4cb4e2c2298f4ac457ba8f82743f31e930b",
		},
		{
			name:  "Bytes with whitespace to trim",
			input: []byte("  test string  \n"),
			// Should be the same as above after trimming
			expected: "d5579c46dfcc7f18207013e65b44e4cb4e2c2298f4ac457ba8f82743f31e930b",
		},
		{
			name:  "Empty bytes",
			input: []byte{},
			// SHA256 hash of empty string
			expected: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := generateConfigHash(tt.input)
			if result != tt.expected {
				t.Errorf("Expected hash %q, got %q", tt.expected, result)
			}
		})
	}
}

func TestGenerateSpireControllerManagerConfigYaml(t *testing.T) {
	validConfig := createValidConfig()

	validZTWIM := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			ClusterName:     "test-cluster",
			BundleConfigMap: "spire-bundle",
		},
	}

	tests := []struct {
		name        string
		config      *v1alpha1.SpireServerSpec
		ztwim       *v1alpha1.ZeroTrustWorkloadIdentityManager
		expectError bool
		errorMsg    string
		checkFields map[string]string
	}{
		{
			name:        "Valid config",
			config:      validConfig,
			ztwim:       validZTWIM,
			expectError: false,
			checkFields: map[string]string{
				"clusterName: test-cluster":            "",
				"trustDomain: example.org":             "",
				"entryIDPrefix: test-cluster":          "",
				"spireServerSocketPath":                "/tmp/spire-server/private/api.sock",
				"apiVersion: spire.spiffe.io/v1alpha1": "",
				fmt.Sprintf("gcInterval: %d", int64(defaultControllerManagerGCInterval)): "",
			},
		},
		{
			name:   "Empty trust domain",
			config: &v1alpha1.SpireServerSpec{},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
					TrustDomain: "",
					ClusterName: "test-cluster",
				},
			},
			expectError: true,
			errorMsg:    "trust_domain is empty",
		},
		{
			name:   "Empty cluster name",
			config: &v1alpha1.SpireServerSpec{},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
					TrustDomain: "example.org",
					ClusterName: "",
				},
			},
			expectError: true,
			errorMsg:    "cluster name is empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			yamlStr, err := generateSpireControllerManagerConfigYaml(tt.config, tt.ztwim, nil)

			// Check error expectations
			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error containing %q, got nil", tt.errorMsg)
				} else if !strings.Contains(err.Error(), tt.errorMsg) {
					t.Errorf("Expected error containing %q, got %q", tt.errorMsg, err.Error())
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			// Check expected content
			for content := range tt.checkFields {
				if !strings.Contains(yamlStr, content) {
					t.Errorf("Expected YAML to contain %q, but it doesn't", content)
				}
			}
		})
	}
}

func TestGenerateControllerManagerConfigMap(t *testing.T) {
	testYAML := "test: yaml\nkey: value"

	cm := generateControllerManagerConfigMap(testYAML)

	// Check ConfigMap metadata
	if cm.Name != "spire-controller-manager" {
		t.Errorf("Expected name 'spire-controller-manager', got %q", cm.Name)
	}

	if cm.Namespace != utils.GetOperatorNamespace() {
		t.Errorf("Expected namespace %q, got %q", utils.GetOperatorNamespace(), cm.Namespace)
	}

	// Check labels - now using standardized labeling
	expectedLabels := utils.SpireControllerManagerLabels(nil)
	for k, v := range expectedLabels {
		if cm.Labels[k] != v {
			t.Errorf("Expected label %q to be %q, got %q", k, v, cm.Labels[k])
		}
	}

	// Check data
	configData, exists := cm.Data[utils.SpireControllerManagerConfigKey]
	if !exists {
		t.Fatal("Expected controller-manager-config.yaml data to exist in ConfigMap")
	}

	if configData != testYAML {
		t.Errorf("Expected YAML data %q, got %q", testYAML, configData)
	}
}

func TestGenerateSpireBundleConfigMap(t *testing.T) {
	validConfig := createValidConfig()

	validZTWIM := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			BundleConfigMap: "spire-bundle",
		},
	}

	tests := []struct {
		name        string
		config      *v1alpha1.SpireServerSpec
		ztwim       *v1alpha1.ZeroTrustWorkloadIdentityManager
		expectError bool
		errorMsg    string
	}{
		{
			name:        "Valid config",
			config:      validConfig,
			ztwim:       validZTWIM,
			expectError: false,
		},
		{
			name:   "Empty bundle configmap",
			config: &v1alpha1.SpireServerSpec{},
			ztwim: &v1alpha1.ZeroTrustWorkloadIdentityManager{
				Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
					TrustDomain:     "example.org",
					BundleConfigMap: "",
				},
			},
			expectError: true,
			errorMsg:    "bundle ConfigMap is empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cm, err := generateSpireBundleConfigMap(tt.config, tt.ztwim)

			// Check error expectations
			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error containing %q, got nil", tt.errorMsg)
				} else if !strings.Contains(err.Error(), tt.errorMsg) {
					t.Errorf("Expected error containing %q, got %q", tt.errorMsg, err.Error())
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			// Check ConfigMap metadata
			if cm.Name != tt.ztwim.Spec.BundleConfigMap {
				t.Errorf("Expected name %q, got %q", tt.ztwim.Spec.BundleConfigMap, cm.Name)
			}

			if cm.Namespace != utils.GetOperatorNamespace() {
				t.Errorf("Expected namespace %q, got %q", utils.GetOperatorNamespace(), cm.Namespace)
			}

			// Check labels
			if cm.Labels["app.kubernetes.io/name"] != "spire-server" {
				t.Errorf("Expected app label 'spire-server', got %q", cm.Labels["app"])
			}

			if cm.Labels[utils.AppManagedByLabelKey] != utils.AppManagedByLabelValue {
				t.Errorf("Expected label %q to be %q, got %q",
					utils.AppManagedByLabelKey,
					utils.AppManagedByLabelValue,
					cm.Labels[utils.AppManagedByLabelKey])
			}
		})
	}
}

// Helper function to create a valid config for testing
func createValidConfig() *v1alpha1.SpireServerSpec {
	return &v1alpha1.SpireServerSpec{
		JwtIssuer: "example.org",
		CASubject: v1alpha1.CASubject{
			CommonName:   "SPIRE Server CA",
			Country:      "US",
			Organization: "SPIRE",
		},
		Datastore: v1alpha1.DataStore{
			ConnectionString: "postgresql://postgres:password@postgres:5432/spire",
			DatabaseType:     "postgres",
			DisableMigration: "false",
			MaxIdleConns:     10,
			MaxOpenConns:     20,
		},
		CommonConfig: v1alpha1.CommonConfig{
			Labels: map[string]string{
				"custom-label": "value",
			},
		},
		// Add the new TTL configuration fields with default values
		CAValidity:          metav1.Duration{Duration: mustParseDuration("24h")},
		DefaultX509Validity: metav1.Duration{Duration: mustParseDuration("1h")},
		DefaultJWTValidity:  metav1.Duration{Duration: mustParseDuration("10m")},
	}
}

// Helper function to parse duration strings for testing
func mustParseDuration(s string) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		panic(err)
	}
	return d
}

func TestGetCAKeyType(t *testing.T) {
	tests := []struct {
		name     string
		keyType  string
		expected string
	}{
		{
			name:     "Empty string returns default rsa-2048",
			keyType:  "",
			expected: "rsa-2048",
		},
		{
			name:     "rsa-2048 key type",
			keyType:  "rsa-2048",
			expected: "rsa-2048",
		},
		{
			name:     "rsa-4096 key type",
			keyType:  "rsa-4096",
			expected: "rsa-4096",
		},
		{
			name:     "ec-p256 key type",
			keyType:  "ec-p256",
			expected: "ec-p256",
		},
		{
			name:     "ec-p384 key type",
			keyType:  "ec-p384",
			expected: "ec-p384",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getCAKeyType(tt.keyType)
			if result != tt.expected {
				t.Errorf("Expected %q, got %q", tt.expected, result)
			}
		})
	}
}

func TestBuildDataStorePluginData(t *testing.T) {
	t.Run("Basic PostgreSQL config", func(t *testing.T) {
		datastore := v1alpha1.DataStore{
			DatabaseType:     "postgres",
			ConnectionString: "dbname=spire user=spire host=localhost",
			DisableMigration: "false",
			MaxIdleConns:     10,
			MaxOpenConns:     100,
		}

		pluginData := buildDataStorePluginData(datastore)

		if pluginData["database_type"] != "postgres" {
			t.Errorf("Expected database_type 'postgres', got %v", pluginData["database_type"])
		}
		if pluginData["connection_string"] != "dbname=spire user=spire host=localhost" {
			t.Errorf("Expected connection_string, got %v", pluginData["connection_string"])
		}
		if pluginData["max_idle_conns"] != 10 {
			t.Errorf("Expected max_idle_conns 10, got %v", pluginData["max_idle_conns"])
		}
		if pluginData["max_open_conns"] != 100 {
			t.Errorf("Expected max_open_conns 100, got %v", pluginData["max_open_conns"])
		}
		// conn_max_lifetime should not be set when value is 0
		if _, exists := pluginData["conn_max_lifetime"]; exists {
			t.Error("conn_max_lifetime should not be set when value is 0")
		}
	})

	t.Run("PostgreSQL config with conn_max_lifetime", func(t *testing.T) {
		datastore := v1alpha1.DataStore{
			DatabaseType:     "postgres",
			ConnectionString: "dbname=spire user=spire host=localhost",
			DisableMigration: "false",
			MaxIdleConns:     10,
			MaxOpenConns:     100,
			ConnMaxLifetime:  3600, // 1 hour in seconds
		}

		pluginData := buildDataStorePluginData(datastore)

		connMaxLifetime, exists := pluginData["conn_max_lifetime"]
		if !exists {
			t.Fatal("conn_max_lifetime should be set")
		}
		if connMaxLifetime != "3600s" {
			t.Errorf("Expected conn_max_lifetime '3600s', got %v", connMaxLifetime)
		}
	})

	t.Run("Full config with all options", func(t *testing.T) {
		datastore := v1alpha1.DataStore{
			DatabaseType:     "mysql",
			ConnectionString: "user:password@tcp(localhost:3306)/spire?parseTime=true",
			DisableMigration: "true",
			MaxIdleConns:     20,
			MaxOpenConns:     200,
			ConnMaxLifetime:  7200,
		}

		pluginData := buildDataStorePluginData(datastore)

		// Verify all fields are set correctly
		if pluginData["database_type"] != "mysql" {
			t.Errorf("Expected database_type 'mysql', got %v", pluginData["database_type"])
		}
		if pluginData["disable_migration"] != true {
			t.Errorf("Expected disable_migration true, got %v", pluginData["disable_migration"])
		}
		if pluginData["max_idle_conns"] != 20 {
			t.Errorf("Expected max_idle_conns 20, got %v", pluginData["max_idle_conns"])
		}
		if pluginData["max_open_conns"] != 200 {
			t.Errorf("Expected max_open_conns 200, got %v", pluginData["max_open_conns"])
		}
		if pluginData["conn_max_lifetime"] != "7200s" {
			t.Errorf("Expected conn_max_lifetime '7200s', got %v", pluginData["conn_max_lifetime"])
		}
	})
}

func TestGenerateServerConfMapWithKeyTypes(t *testing.T) {
	tests := []struct {
		name           string
		caKeyType      string
		jwtKeyType     string
		expectedCAKey  string
		expectJWTKey   bool
		expectedJWTKey string
	}{
		{
			name:          "Default CA key type, no JWT key type",
			caKeyType:     "",
			jwtKeyType:    "",
			expectedCAKey: "rsa-2048",
			expectJWTKey:  false,
		},
		{
			name:           "RSA-2048 key types",
			caKeyType:      "rsa-2048",
			jwtKeyType:     "rsa-2048",
			expectedCAKey:  "rsa-2048",
			expectJWTKey:   true,
			expectedJWTKey: "rsa-2048",
		},
		{
			name:           "RSA-4096 key types",
			caKeyType:      "rsa-4096",
			jwtKeyType:     "rsa-4096",
			expectedCAKey:  "rsa-4096",
			expectJWTKey:   true,
			expectedJWTKey: "rsa-4096",
		},
		{
			name:           "EC-P256 key types",
			caKeyType:      "ec-p256",
			jwtKeyType:     "ec-p256",
			expectedCAKey:  "ec-p256",
			expectJWTKey:   true,
			expectedJWTKey: "ec-p256",
		},
		{
			name:           "EC-P384 key types",
			caKeyType:      "ec-p384",
			jwtKeyType:     "ec-p384",
			expectedCAKey:  "ec-p384",
			expectJWTKey:   true,
			expectedJWTKey: "ec-p384",
		},
		{
			name:           "Mixed key types - CA rsa-2048, JWT ec-p384",
			caKeyType:      "rsa-2048",
			jwtKeyType:     "ec-p384",
			expectedCAKey:  "rsa-2048",
			expectJWTKey:   true,
			expectedJWTKey: "ec-p384",
		},
		{
			name:          "Only CA key type set",
			caKeyType:     "ec-p384",
			jwtKeyType:    "",
			expectedCAKey: "ec-p384",
			expectJWTKey:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := createValidConfig()
			config.CAKeyType = tt.caKeyType
			config.JWTKeyType = tt.jwtKeyType

			validZTWIM := &v1alpha1.ZeroTrustWorkloadIdentityManager{
				Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
					TrustDomain:     "example.org",
					BundleConfigMap: "spire-bundle",
				},
			}

			confMap := generateServerConfMap(config, validZTWIM, nil)

			// Get server section
			server, ok := confMap["server"].(map[string]interface{})
			if !ok {
				t.Fatal("Failed to get server section")
			}

			// Check CA key type
			if caKeyType, ok := server["ca_key_type"].(string); !ok {
				t.Errorf("Expected ca_key_type to be a string, got %T", server["ca_key_type"])
			} else if caKeyType != tt.expectedCAKey {
				t.Errorf("Expected ca_key_type %q, got %q", tt.expectedCAKey, caKeyType)
			}

			// Check JWT key type
			if tt.expectJWTKey {
				if jwtKeyType, ok := server["jwt_key_type"].(string); !ok {
					t.Errorf("Expected jwt_key_type to be a string, got %T", server["jwt_key_type"])
				} else if jwtKeyType != tt.expectedJWTKey {
					t.Errorf("Expected jwt_key_type %q, got %q", tt.expectedJWTKey, jwtKeyType)
				}
			} else {
				if _, exists := server["jwt_key_type"]; exists {
					t.Errorf("Expected jwt_key_type to not be present, but it exists with value %v", server["jwt_key_type"])
				}
			}
		})
	}
}

func TestGenerateSpireServerConfigMapWithKeyTypes(t *testing.T) {
	tests := []struct {
		name           string
		caKeyType      string
		jwtKeyType     string
		expectedCAKey  string
		expectJWTKey   bool
		expectedJWTKey string
	}{
		{
			name:           "Both key types specified",
			caKeyType:      "rsa-4096",
			jwtKeyType:     "ec-p384",
			expectedCAKey:  "rsa-4096",
			expectJWTKey:   true,
			expectedJWTKey: "ec-p384",
		},
		{
			name:          "Only CA key type, JWT not specified",
			caKeyType:     "ec-p256",
			jwtKeyType:    "",
			expectedCAKey: "ec-p256",
			expectJWTKey:  false,
		},
		{
			name:           "Default CA key type, JWT specified",
			caKeyType:      "",
			jwtKeyType:     "rsa-2048",
			expectedCAKey:  "rsa-2048",
			expectJWTKey:   true,
			expectedJWTKey: "rsa-2048",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := createValidConfig()
			config.CAKeyType = tt.caKeyType
			config.JWTKeyType = tt.jwtKeyType

			validZTWIM := &v1alpha1.ZeroTrustWorkloadIdentityManager{
				Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
					TrustDomain:     "example.org",
					BundleConfigMap: "spire-bundle",
				},
			}

			cm, err := generateSpireServerConfigMap(config, validZTWIM, nil)
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			// Verify config data exists
			configData, exists := cm.Data[utils.SpireServerConfigKey]
			if !exists {
				t.Fatal("Expected server.conf data to exist in ConfigMap")
			}

			// Validate JSON
			var configMap map[string]interface{}
			if err := json.Unmarshal([]byte(configData), &configMap); err != nil {
				t.Fatalf("Failed to unmarshal server.conf JSON: %v", err)
			}

			// Verify server section contains key type fields
			serverConfig, ok := configMap["server"].(map[string]interface{})
			if !ok {
				t.Fatal("Failed to get server section from config")
			}

			// Check CA key type
			if caKeyType, ok := serverConfig["ca_key_type"].(string); !ok {
				t.Errorf("Expected ca_key_type to be a string, got %T", serverConfig["ca_key_type"])
			} else if caKeyType != tt.expectedCAKey {
				t.Errorf("Expected ca_key_type %q, got %q", tt.expectedCAKey, caKeyType)
			}

			// Check JWT key type
			if tt.expectJWTKey {
				if jwtKeyType, ok := serverConfig["jwt_key_type"].(string); !ok {
					t.Errorf("Expected jwt_key_type to be a string, got %T", serverConfig["jwt_key_type"])
				} else if jwtKeyType != tt.expectedJWTKey {
					t.Errorf("Expected jwt_key_type %q, got %q", tt.expectedJWTKey, jwtKeyType)
				}
			} else {
				if _, exists := serverConfig["jwt_key_type"]; exists {
					t.Errorf("Expected jwt_key_type to not be present, but it exists with value %v", serverConfig["jwt_key_type"])
				}
			}
		})
	}
}

func TestGenerateFederationConfig(t *testing.T) {
	tests := []struct {
		name        string
		federation  *v1alpha1.FederationConfig
		checkFields map[string]interface{}
	}{
		{
			name: "https_spiffe bundle endpoint",
			federation: &v1alpha1.FederationConfig{
				BundleEndpoint: v1alpha1.BundleEndpointConfig{
					Profile:     v1alpha1.HttpsSpiffeProfile,
					RefreshHint: 300,
				},
			},
			checkFields: map[string]interface{}{
				"bundle_endpoint_exists": true,
				"federates_with_exists":  false,
			},
		},
		{
			name: "https_web bundle endpoint with ACME",
			federation: &v1alpha1.FederationConfig{
				BundleEndpoint: v1alpha1.BundleEndpointConfig{
					Profile:     v1alpha1.HttpsWebProfile,
					RefreshHint: 600,
					HttpsWeb: &v1alpha1.HttpsWebConfig{
						Acme: &v1alpha1.AcmeConfig{
							DirectoryUrl: "https://acme-v02.api.letsencrypt.org/directory",
							DomainName:   "federation.example.org",
							Email:        "admin@example.org",
							TosAccepted:  "true",
						},
					},
				},
			},
			checkFields: map[string]interface{}{
				"bundle_endpoint_exists": true,
			},
		},
		{
			name: "Federation with remote trust domains",
			federation: &v1alpha1.FederationConfig{
				BundleEndpoint: v1alpha1.BundleEndpointConfig{
					Profile:     v1alpha1.HttpsSpiffeProfile,
					RefreshHint: 300,
				},
				FederatesWith: []v1alpha1.FederatesWithConfig{
					{
						TrustDomain:           "remote1.org",
						BundleEndpointUrl:     "https://remote1.org:8443",
						BundleEndpointProfile: v1alpha1.HttpsSpiffeProfile,
						EndpointSpiffeId:      "spiffe://remote1.org/spire/server",
					},
					{
						TrustDomain:           "remote2.org",
						BundleEndpointUrl:     "https://remote2.org",
						BundleEndpointProfile: v1alpha1.HttpsWebProfile,
					},
				},
			},
			checkFields: map[string]interface{}{
				"bundle_endpoint_exists": true,
				"federates_with_exists":  true,
				"federates_with_count":   2,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			federationConf := generateFederationConfig(tt.federation)

			// Check bundle_endpoint exists
			if tt.checkFields["bundle_endpoint_exists"].(bool) {
				if _, exists := federationConf["bundle_endpoint"]; !exists {
					t.Error("Expected bundle_endpoint to exist in federation config")
				}
			}

			// Check federates_with
			if exists, ok := tt.checkFields["federates_with_exists"].(bool); ok {
				federatesWith, hasField := federationConf["federates_with"]
				if exists && !hasField {
					t.Error("Expected federates_with to exist in federation config")
				}
				if !exists && hasField {
					t.Error("Expected federates_with to not exist in federation config")
				}

				// Check federates_with count
				if count, ok := tt.checkFields["federates_with_count"].(int); ok && hasField {
					federatesWithMap := federatesWith.(map[string]interface{})
					if len(federatesWithMap) != count {
						t.Errorf("Expected %d federates_with entries, got %d", count, len(federatesWithMap))
					}
				}
			}
		})
	}
}

func TestGenerateBundleEndpointConfig(t *testing.T) {
	tests := []struct {
		name             string
		bundleEndpoint   *v1alpha1.BundleEndpointConfig
		expectedPort     int
		expectedProfile  string
		checkRefreshHint bool
		expectedRefresh  string
	}{
		{
			name: "https_spiffe profile",
			bundleEndpoint: &v1alpha1.BundleEndpointConfig{
				Profile:     v1alpha1.HttpsSpiffeProfile,
				RefreshHint: 300,
			},
			expectedPort:     8443,
			expectedProfile:  "https_spiffe",
			checkRefreshHint: true,
			expectedRefresh:  "300s",
		},
		{
			name: "https_spiffe with custom refresh hint",
			bundleEndpoint: &v1alpha1.BundleEndpointConfig{
				Profile:     v1alpha1.HttpsSpiffeProfile,
				RefreshHint: 600,
			},
			expectedPort:     8443,
			expectedProfile:  "https_spiffe",
			checkRefreshHint: true,
			expectedRefresh:  "600s",
		},
		{
			name: "https_web with ACME",
			bundleEndpoint: &v1alpha1.BundleEndpointConfig{
				Profile:     v1alpha1.HttpsWebProfile,
				RefreshHint: 300,
				HttpsWeb: &v1alpha1.HttpsWebConfig{
					Acme: &v1alpha1.AcmeConfig{
						DirectoryUrl: "https://acme-v02.api.letsencrypt.org/directory",
						DomainName:   "federation.example.org",
						Email:        "admin@example.org",
						TosAccepted:  "true",
					},
				},
			},
			expectedPort:     8443,
			expectedProfile:  "https_web",
			checkRefreshHint: true,
			expectedRefresh:  "300s",
		},
		{
			name: "https_web with ServingCert",
			bundleEndpoint: &v1alpha1.BundleEndpointConfig{
				Profile:     v1alpha1.HttpsWebProfile,
				RefreshHint: 300,
				HttpsWeb: &v1alpha1.HttpsWebConfig{
					ServingCert: &v1alpha1.ServingCertConfig{
						FileSyncInterval: 3600,
					},
				},
			},
			expectedPort:     8443,
			expectedProfile:  "https_web",
			checkRefreshHint: true,
			expectedRefresh:  "300s",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			endpointConfig := generateBundleEndpointConfig(tt.bundleEndpoint)

			// Check port
			if port, ok := endpointConfig["port"].(int); !ok || port != tt.expectedPort {
				t.Errorf("Expected port %d, got %v", tt.expectedPort, endpointConfig["port"])
			}

			// Check address
			if address, ok := endpointConfig["address"].(string); !ok || address != "0.0.0.0" {
				t.Errorf("Expected address 0.0.0.0, got %v", endpointConfig["address"])
			}

			// Check refresh hint
			if tt.checkRefreshHint {
				if refresh, ok := endpointConfig["refresh_hint"].(string); !ok || refresh != tt.expectedRefresh {
					t.Errorf("Expected refresh_hint %q, got %v", tt.expectedRefresh, endpointConfig["refresh_hint"])
				}
			}

			// Check profile exists
			if _, exists := endpointConfig["profile"]; !exists {
				t.Error("Expected profile to exist in endpoint config")
			}
		})
	}
}

func TestGenerateFederationConfigWithFederatesWith(t *testing.T) {
	federation := &v1alpha1.FederationConfig{
		BundleEndpoint: v1alpha1.BundleEndpointConfig{
			Profile:     v1alpha1.HttpsSpiffeProfile,
			RefreshHint: 300,
		},
		FederatesWith: []v1alpha1.FederatesWithConfig{
			{
				TrustDomain:           "remote1.org",
				BundleEndpointUrl:     "https://remote1.org:8443",
				BundleEndpointProfile: v1alpha1.HttpsSpiffeProfile,
				EndpointSpiffeId:      "spiffe://remote1.org/spire/server",
			},
			{
				TrustDomain:           "remote2.org",
				BundleEndpointUrl:     "https://remote2.org",
				BundleEndpointProfile: v1alpha1.HttpsWebProfile,
			},
		},
	}

	federationConf := generateFederationConfig(federation)

	// Check federates_with exists and has correct entries
	federatesWith, exists := federationConf["federates_with"]
	if !exists {
		t.Fatal("Expected federates_with to exist")
	}

	federatesWithMap, ok := federatesWith.(map[string]interface{})
	if !ok {
		t.Fatal("Expected federates_with to be a map")
	}

	// Check remote1.org
	remote1, exists := federatesWithMap["remote1.org"]
	if !exists {
		t.Error("Expected remote1.org to exist in federates_with")
	} else {
		remote1Map := remote1.(map[string]interface{})
		if remote1Map["bundle_endpoint_url"] != "https://remote1.org:8443" {
			t.Errorf("Expected bundle_endpoint_url https://remote1.org:8443, got %v", remote1Map["bundle_endpoint_url"])
		}

		// Check https_spiffe profile
		if profile, exists := remote1Map["bundle_endpoint_profile"]; exists {
			profileMap := profile.(map[string]interface{})
			if _, exists := profileMap["https_spiffe"]; !exists {
				t.Error("Expected https_spiffe profile for remote1.org")
			}
		}
	}

	// Check remote2.org
	remote2, exists := federatesWithMap["remote2.org"]
	if !exists {
		t.Error("Expected remote2.org to exist in federates_with")
	} else {
		remote2Map := remote2.(map[string]interface{})
		if remote2Map["bundle_endpoint_url"] != "https://remote2.org" {
			t.Errorf("Expected bundle_endpoint_url https://remote2.org, got %v", remote2Map["bundle_endpoint_url"])
		}

		// Check https_web profile
		if profile, exists := remote2Map["bundle_endpoint_profile"]; exists {
			profileMap := profile.(map[string]interface{})
			if _, exists := profileMap["https_web"]; !exists {
				t.Error("Expected https_web profile for remote2.org")
			}
		}
	}
}

// TestReconcileSpireServerConfigMap tests the reconcileSpireServerConfigMap function
func TestReconcileSpireServerConfigMap(t *testing.T) {
	tests := []struct {
		name           string
		setupClient    func(*fakes.FakeCustomCtrlClient)
		modifyServer   func(*v1alpha1.SpireServer)
		modifyZTWIM    func(*v1alpha1.ZeroTrustWorkloadIdentityManager)
		createOnlyMode bool
		useEmptyScheme bool
		expectError    bool
		expectCreate   bool
		expectUpdate   bool
		expectHash     bool
	}{
		{
			name: "create success",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				fc.GetReturns(kerrors.NewNotFound(schema.GroupResource{}, "spire-server"))
				fc.CreateReturns(nil)
			},
			expectCreate: true,
			expectHash:   true,
		},
		{
			name: "create error",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				fc.GetReturns(kerrors.NewNotFound(schema.GroupResource{}, "spire-server"))
				fc.CreateReturns(errors.New("create failed"))
			},
			expectError: true,
		},
		{
			name: "get error",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				fc.GetReturns(errors.New("connection refused"))
			},
			expectError: true,
		},
		{
			name: "update success",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				existingCM := &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:            "spire-server",
						Namespace:       utils.GetOperatorNamespace(),
						ResourceVersion: "123",
						Labels:          map[string]string{utils.AppManagedByLabelKey: utils.AppManagedByLabelValue},
					},
					Data: map[string]string{utils.SpireServerConfigKey: "old-config"},
				}
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					if cm, ok := obj.(*corev1.ConfigMap); ok {
						*cm = *existingCM
					}
					return nil
				}
				fc.UpdateReturns(nil)
			},
			expectUpdate: true,
			expectHash:   true,
		},
		{
			name: "update error",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				existingCM := &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:            "spire-server",
						Namespace:       utils.GetOperatorNamespace(),
						ResourceVersion: "123",
						Labels:          map[string]string{utils.AppManagedByLabelKey: utils.AppManagedByLabelValue},
					},
					Data: map[string]string{utils.SpireServerConfigKey: "old-config"},
				}
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					if cm, ok := obj.(*corev1.ConfigMap); ok {
						*cm = *existingCM
					}
					return nil
				}
				fc.UpdateReturns(errors.New("update conflict"))
			},
			expectError:  true,
			expectUpdate: true,
		},
		{
			name: "create only mode skips update",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				existingCM := &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:            "spire-server",
						Namespace:       utils.GetOperatorNamespace(),
						ResourceVersion: "123",
						Labels:          map[string]string{utils.AppManagedByLabelKey: utils.AppManagedByLabelValue},
					},
					Data: map[string]string{utils.SpireServerConfigKey: "old-config"},
				}
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					if cm, ok := obj.(*corev1.ConfigMap); ok {
						*cm = *existingCM
					}
					return nil
				}
			},
			createOnlyMode: true,
			expectHash:     true,
		},
		{
			name:           "set controller reference error",
			setupClient:    func(fc *fakes.FakeCustomCtrlClient) {},
			useEmptyScheme: true,
			expectError:    true,
		},
		{
			name:        "nil config returns error",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {},
			modifyServer: func(s *v1alpha1.SpireServer) {
				s.Spec = v1alpha1.SpireServerSpec{}
			},
			modifyZTWIM: func(z *v1alpha1.ZeroTrustWorkloadIdentityManager) {
				z.Spec.TrustDomain = ""
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			var reconciler *SpireServerReconciler
			if tt.useEmptyScheme {
				reconciler = &SpireServerReconciler{
					ctrlClient:    fakeClient,
					ctx:           context.Background(),
					log:           logr.Discard(),
					scheme:        runtime.NewScheme(),
					eventRecorder: record.NewFakeRecorder(100),
				}
			} else {
				reconciler = newConfigMapTestReconciler(fakeClient)
			}
			tt.setupClient(fakeClient)

			server := createTestSpireServer()
			ztwim := createTestZTWIM()
			if tt.modifyServer != nil {
				tt.modifyServer(server)
			}
			if tt.modifyZTWIM != nil {
				tt.modifyZTWIM(ztwim)
			}
			statusMgr := status.NewManager(fakeClient)

			hash, err := reconciler.reconcileSpireServerConfigMap(context.Background(), server, statusMgr, ztwim, nil, tt.createOnlyMode)

			if tt.expectError && err == nil {
				t.Error("Expected error but got none")
			}
			if !tt.expectError && err != nil {
				t.Errorf("Expected no error, got: %v", err)
			}
			if tt.expectHash && hash == "" {
				t.Error("Expected non-empty config hash")
			}
			if tt.expectCreate && fakeClient.CreateCallCount() != 1 {
				t.Errorf("Expected Create to be called once, got %d", fakeClient.CreateCallCount())
			}
			if tt.expectUpdate && fakeClient.UpdateCallCount() != 1 {
				t.Errorf("Expected Update to be called once, got %d", fakeClient.UpdateCallCount())
			}
			if !tt.expectUpdate && fakeClient.UpdateCallCount() != 0 {
				t.Error("Expected Update not to be called")
			}
		})
	}
}

// TestReconcileSpireControllerManagerConfigMap tests the reconcileSpireControllerManagerConfigMap function
func TestReconcileSpireControllerManagerConfigMap(t *testing.T) {
	tests := []struct {
		name           string
		setupClient    func(*fakes.FakeCustomCtrlClient)
		createOnlyMode bool
		useEmptyScheme bool
		expectError    bool
		expectCreate   bool
		expectUpdate   bool
		expectHash     bool
	}{
		{
			name: "create success",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				fc.GetReturns(kerrors.NewNotFound(schema.GroupResource{}, "spire-controller-manager-config"))
				fc.CreateReturns(nil)
			},
			expectCreate: true,
			expectHash:   true,
		},
		{
			name: "create error",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				fc.GetReturns(kerrors.NewNotFound(schema.GroupResource{}, "spire-controller-manager-config"))
				fc.CreateReturns(errors.New("create failed"))
			},
			expectError: true,
		},
		{
			name: "get error",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				fc.GetReturns(errors.New("connection refused"))
			},
			expectError: true,
		},
		{
			name: "update success",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				existingCM := &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:            "spire-controller-manager-config",
						Namespace:       utils.GetOperatorNamespace(),
						ResourceVersion: "123",
						Labels:          map[string]string{utils.AppManagedByLabelKey: utils.AppManagedByLabelValue},
					},
					Data: map[string]string{"spire-controller-manager-config.yaml": "old-config"},
				}
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					if cm, ok := obj.(*corev1.ConfigMap); ok {
						*cm = *existingCM
					}
					return nil
				}
				fc.UpdateReturns(nil)
			},
			expectUpdate: true,
			expectHash:   true,
		},
		{
			name: "create only mode skips update",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				existingCM := &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:            "spire-controller-manager-config",
						Namespace:       utils.GetOperatorNamespace(),
						ResourceVersion: "123",
						Labels:          map[string]string{utils.AppManagedByLabelKey: utils.AppManagedByLabelValue},
					},
					Data: map[string]string{"spire-controller-manager-config.yaml": "old-config"},
				}
				fc.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					if cm, ok := obj.(*corev1.ConfigMap); ok {
						*cm = *existingCM
					}
					return nil
				}
			},
			createOnlyMode: true,
			expectHash:     true,
		},
		{
			name:           "set controller reference error",
			setupClient:    func(fc *fakes.FakeCustomCtrlClient) {},
			useEmptyScheme: true,
			expectError:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			var reconciler *SpireServerReconciler
			if tt.useEmptyScheme {
				reconciler = &SpireServerReconciler{
					ctrlClient:    fakeClient,
					ctx:           context.Background(),
					log:           logr.Discard(),
					scheme:        runtime.NewScheme(),
					eventRecorder: record.NewFakeRecorder(100),
				}
			} else {
				reconciler = newConfigMapTestReconciler(fakeClient)
			}
			tt.setupClient(fakeClient)

			server := createTestSpireServer()
			ztwim := createTestZTWIM()
			statusMgr := status.NewManager(fakeClient)

			hash, err := reconciler.reconcileSpireControllerManagerConfigMap(context.Background(), server, statusMgr, ztwim, nil, tt.createOnlyMode)

			if tt.expectError && err == nil {
				t.Error("Expected error but got none")
			}
			if !tt.expectError && err != nil {
				t.Errorf("Expected no error, got: %v", err)
			}
			if tt.expectHash && hash == "" {
				t.Error("Expected non-empty config hash")
			}
			if tt.expectCreate && fakeClient.CreateCallCount() != 1 {
				t.Errorf("Expected Create to be called once, got %d", fakeClient.CreateCallCount())
			}
			if tt.expectUpdate && fakeClient.UpdateCallCount() != 1 {
				t.Errorf("Expected Update to be called once, got %d", fakeClient.UpdateCallCount())
			}
			if !tt.expectUpdate && fakeClient.UpdateCallCount() != 0 {
				t.Error("Expected Update not to be called")
			}
		})
	}
}

// TestReconcileSpireBundleConfigMap tests the reconcileSpireBundleConfigMap function
func TestReconcileSpireBundleConfigMap(t *testing.T) {
	tests := []struct {
		name           string
		setupClient    func(*fakes.FakeCustomCtrlClient)
		useEmptyScheme bool
		expectError    bool
		expectCreate   bool
	}{
		{
			name: "create success",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				fc.CreateReturns(nil)
			},
			expectCreate: true,
		},
		{
			name: "create error",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				fc.CreateReturns(errors.New("create failed"))
			},
			expectError: true,
		},
		{
			name: "already exists is not error",
			setupClient: func(fc *fakes.FakeCustomCtrlClient) {
				fc.CreateReturns(kerrors.NewAlreadyExists(schema.GroupResource{}, "spire-bundle"))
			},
			expectCreate: true,
		},
		{
			name:           "set controller reference error",
			setupClient:    func(fc *fakes.FakeCustomCtrlClient) {},
			useEmptyScheme: true,
			expectError:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			var reconciler *SpireServerReconciler
			if tt.useEmptyScheme {
				reconciler = &SpireServerReconciler{
					ctrlClient:    fakeClient,
					ctx:           context.Background(),
					log:           logr.Discard(),
					scheme:        runtime.NewScheme(),
					eventRecorder: record.NewFakeRecorder(100),
				}
			} else {
				reconciler = newConfigMapTestReconciler(fakeClient)
			}
			tt.setupClient(fakeClient)

			server := createTestSpireServer()
			ztwim := createTestZTWIM()
			statusMgr := status.NewManager(fakeClient)

			err := reconciler.reconcileSpireBundleConfigMap(context.Background(), server, statusMgr, ztwim)

			if tt.expectError && err == nil {
				t.Error("Expected error but got none")
			}
			if !tt.expectError && err != nil {
				t.Errorf("Expected no error, got: %v", err)
			}
			if tt.expectCreate && fakeClient.CreateCallCount() != 1 {
				t.Errorf("Expected Create to be called once, got %d", fakeClient.CreateCallCount())
			}
		})
	}
}

// newConfigMapTestReconciler creates a reconciler for ConfigMap tests
func newConfigMapTestReconciler(fakeClient *fakes.FakeCustomCtrlClient) *SpireServerReconciler {
	scheme := runtime.NewScheme()
	_ = v1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)
	return &SpireServerReconciler{
		ctrlClient:    fakeClient,
		ctx:           context.Background(),
		log:           logr.Discard(),
		scheme:        scheme,
		eventRecorder: record.NewFakeRecorder(100),
	}
}

// createTestSpireServer creates a test SpireServer for ConfigMap tests
func createTestSpireServer() *v1alpha1.SpireServer {
	return &v1alpha1.SpireServer{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cluster",
			UID:  "test-uid",
		},
		Spec: v1alpha1.SpireServerSpec{
			Datastore: v1alpha1.DataStore{
				DatabaseType:     "postgres",
				ConnectionString: "postgresql://postgres:password@postgres:5432/spire",
			},
			JwtIssuer: "https://oidc.example.org",
			CAValidity: metav1.Duration{
				Duration: 24 * time.Hour,
			},
			DefaultX509Validity: metav1.Duration{
				Duration: 1 * time.Hour,
			},
		},
	}
}

// createTestZTWIM creates a test ZeroTrustWorkloadIdentityManager for ConfigMap tests
func createTestZTWIM() *v1alpha1.ZeroTrustWorkloadIdentityManager {
	return &v1alpha1.ZeroTrustWorkloadIdentityManager{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cluster",
		},
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			BundleConfigMap: "spire-bundle",
			ClusterName:     "test-cluster",
		},
	}
}

func TestGenerateServerConfMap_WithCertManagerUpstreamAuthority(t *testing.T) {
	config := createValidConfig()
	config.UpstreamAuthority = &v1alpha1.UpstreamAuthorityConfig{
		CertManager: &v1alpha1.UpstreamAuthorityCertManager{
			Namespace:   "cert-manager",
			IssuerName:  "spire-ca",
			IssuerKind:  "ClusterIssuer",
			IssuerGroup: "cert-manager.io",
		},
	}

	ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			BundleConfigMap: "spire-bundle",
			ClusterName:     "test-cluster",
		},
	}

	confMap := generateServerConfMap(config, ztwim, nil)

	plugins, ok := confMap["plugins"].(map[string]interface{})
	if !ok {
		t.Fatal("Failed to get plugins section")
	}

	ua, ok := plugins["UpstreamAuthority"].([]map[string]interface{})
	if !ok || len(ua) == 0 {
		t.Fatal("Expected UpstreamAuthority plugin block")
	}

	cmPlugin, ok := ua[0]["cert-manager"].(map[string]interface{})
	if !ok {
		t.Fatal("Expected cert-manager plugin")
	}

	pd, ok := cmPlugin["plugin_data"].(map[string]interface{})
	if !ok {
		t.Fatal("Expected plugin_data in cert-manager plugin")
	}

	if pd["issuer_name"] != "spire-ca" {
		t.Errorf("Expected issuer_name %q, got %v", "spire-ca", pd["issuer_name"])
	}
	if pd["issuer_kind"] != "ClusterIssuer" {
		t.Errorf("Expected issuer_kind %q, got %v", "ClusterIssuer", pd["issuer_kind"])
	}
	if pd["issuer_group"] != "cert-manager.io" {
		t.Errorf("Expected issuer_group %q, got %v", "cert-manager.io", pd["issuer_group"])
	}
	if pd["namespace"] != "cert-manager" {
		t.Errorf("Expected namespace %q, got %v", "cert-manager", pd["namespace"])
	}
}

func TestGenerateServerConfMap_WithVaultUpstreamAuthority(t *testing.T) {
	config := createValidConfig()
	config.UpstreamAuthority = &v1alpha1.UpstreamAuthorityConfig{
		Vault: &v1alpha1.UpstreamAuthorityVault{
			VaultAddr:     "https://vault.example.org/",
			PKIMountPoint: "test-pki",
			K8sAuth: &v1alpha1.VaultK8sAuthConfig{
				K8sAuthMountPoint: "my-k8s-auth",
				K8sAuthRoleName:   "spire-role",
				Audience:          "vault",
			},
		},
	}

	ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			BundleConfigMap: "spire-bundle",
			ClusterName:     "test-cluster",
		},
	}

	confMap := generateServerConfMap(config, ztwim, nil)

	plugins, ok := confMap["plugins"].(map[string]interface{})
	if !ok {
		t.Fatal("Failed to get plugins section")
	}

	ua, ok := plugins["UpstreamAuthority"].([]map[string]interface{})
	if !ok || len(ua) == 0 {
		t.Fatal("Expected UpstreamAuthority plugin block")
	}

	vaultPlugin, ok := ua[0]["vault"].(map[string]interface{})
	if !ok {
		t.Fatal("Expected vault plugin")
	}

	pd, ok := vaultPlugin["plugin_data"].(map[string]interface{})
	if !ok {
		t.Fatal("Expected plugin_data in vault plugin")
	}

	if pd["vault_addr"] != "https://vault.example.org/" {
		t.Errorf("Expected vault_addr %q, got %v", "https://vault.example.org/", pd["vault_addr"])
	}
	if pd["pki_mount_point"] != "test-pki" {
		t.Errorf("Expected pki_mount_point %q, got %v", "test-pki", pd["pki_mount_point"])
	}
	if pd["insecure_skip_verify"] != false {
		t.Errorf("Expected insecure_skip_verify false, got %v", pd["insecure_skip_verify"])
	}

	k8sAuth, ok := pd["k8s_auth"].(map[string]interface{})
	if !ok {
		t.Fatal("Expected k8s_auth in vault plugin_data")
	}
	if k8sAuth["k8s_auth_mount_point"] != "my-k8s-auth" {
		t.Errorf("Expected k8s_auth_mount_point %q, got %v", "my-k8s-auth", k8sAuth["k8s_auth_mount_point"])
	}
	if k8sAuth["k8s_auth_role_name"] != "spire-role" {
		t.Errorf("Expected k8s_auth_role_name %q, got %v", "spire-role", k8sAuth["k8s_auth_role_name"])
	}
	if k8sAuth["token_path"] != "/var/run/secrets/tokens/vault" {
		t.Errorf("Expected token_path %q, got %v", "/var/run/secrets/tokens/vault", k8sAuth["token_path"])
	}
}

func TestGenerateServerConfMap_WithoutUpstreamAuthority(t *testing.T) {
	config := createValidConfig()
	ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			BundleConfigMap: "spire-bundle",
			ClusterName:     "test-cluster",
		},
	}

	confMap := generateServerConfMap(config, ztwim, nil)

	plugins, ok := confMap["plugins"].(map[string]interface{})
	if !ok {
		t.Fatal("Failed to get plugins section")
	}

	if _, exists := plugins["UpstreamAuthority"]; exists {
		t.Error("UpstreamAuthority should not be present when not configured")
	}
}

func TestGenerateServerConfMap_VaultWithCACert(t *testing.T) {
	config := createValidConfig()
	config.UpstreamAuthority = &v1alpha1.UpstreamAuthorityConfig{
		Vault: &v1alpha1.UpstreamAuthorityVault{
			VaultAddr: "https://vault.example.org/",
			CACertSecretRef: &v1alpha1.SecretKeyReference{
				Name: "vault-ca-cert",
				Key:  "ca.pem",
			},
			K8sAuth: &v1alpha1.VaultK8sAuthConfig{
				K8sAuthRoleName: "spire-role",
			},
		},
	}

	ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			BundleConfigMap: "spire-bundle",
			ClusterName:     "test-cluster",
		},
	}

	confMap := generateServerConfMap(config, ztwim, nil)

	plugins := confMap["plugins"].(map[string]interface{})
	ua := plugins["UpstreamAuthority"].([]map[string]interface{})
	vaultPlugin := ua[0]["vault"].(map[string]interface{})
	pd := vaultPlugin["plugin_data"].(map[string]interface{})

	if pd["ca_cert_path"] != "/run/spire/upstream-ca/ca.crt" {
		t.Errorf("Expected ca_cert_path %q, got %v", "/run/spire/upstream-ca/ca.crt", pd["ca_cert_path"])
	}
}

func TestGenerateServerConfMap_VaultWithNamespace(t *testing.T) {
	config := createValidConfig()
	config.UpstreamAuthority = &v1alpha1.UpstreamAuthorityConfig{
		Vault: &v1alpha1.UpstreamAuthorityVault{
			VaultAddr:      "https://vault.example.org/",
			VaultNamespace: "admin/team1",
			K8sAuth: &v1alpha1.VaultK8sAuthConfig{
				K8sAuthRoleName: "spire-role",
			},
		},
	}

	ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			BundleConfigMap: "spire-bundle",
			ClusterName:     "test-cluster",
		},
	}

	confMap := generateServerConfMap(config, ztwim, nil)

	plugins := confMap["plugins"].(map[string]interface{})
	ua := plugins["UpstreamAuthority"].([]map[string]interface{})
	vaultPlugin := ua[0]["vault"].(map[string]interface{})
	pd := vaultPlugin["plugin_data"].(map[string]interface{})

	if pd["namespace"] != "admin/team1" {
		t.Errorf("Expected namespace %q, got %v", "admin/team1", pd["namespace"])
	}
}

func TestGenerateServerConfMap_CertManagerDefaults(t *testing.T) {
	config := createValidConfig()
	config.UpstreamAuthority = &v1alpha1.UpstreamAuthorityConfig{
		CertManager: &v1alpha1.UpstreamAuthorityCertManager{
			Namespace:  "sandbox",
			IssuerName: "my-issuer",
		},
	}

	ztwim := &v1alpha1.ZeroTrustWorkloadIdentityManager{
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "example.org",
			BundleConfigMap: "spire-bundle",
			ClusterName:     "test-cluster",
		},
	}

	confMap := generateServerConfMap(config, ztwim, nil)

	plugins := confMap["plugins"].(map[string]interface{})
	ua := plugins["UpstreamAuthority"].([]map[string]interface{})
	cmPlugin := ua[0]["cert-manager"].(map[string]interface{})
	pd := cmPlugin["plugin_data"].(map[string]interface{})

	if pd["issuer_kind"] != "Issuer" {
		t.Errorf("Expected default issuer_kind %q, got %v", "Issuer", pd["issuer_kind"])
	}
	if pd["issuer_group"] != "cert-manager.io" {
		t.Errorf("Expected default issuer_group %q, got %v", "cert-manager.io", pd["issuer_group"])
	}
}

func tlsHashTestServerZTWIM() *v1alpha1.ZeroTrustWorkloadIdentityManager {
	return &v1alpha1.ZeroTrustWorkloadIdentityManager{
		Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{
			TrustDomain:     "hash.test",
			ClusterName:     "hash-cluster",
			BundleConfigMap: "spire-bundle",
		},
	}
}

func partialTLSProfileSpec() *configv1.TLSProfileSpec {
	return &configv1.TLSProfileSpec{
		MinTLSVersion: configv1.VersionTLS12,
	}
}

func fullTLSProfileSpec() *configv1.TLSProfileSpec {
	return &configv1.TLSProfileSpec{
		MinTLSVersion: configv1.VersionTLS13,
		Ciphers: []string{
			"TLS_AES_128_GCM_SHA256",
			"ECDHE-RSA-AES128-GCM-SHA256",
		},
	}
}

func serverConfigHash(t *testing.T, config *v1alpha1.SpireServerSpec, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, tlsProfileSpec *configv1.TLSProfileSpec) string {
	t.Helper()

	confJSON, err := marshalToJSON(generateServerConfMap(config, ztwim, tlsProfileSpec))
	if err != nil {
		t.Fatalf("marshal server config: %v", err)
	}

	return generateConfigHash(confJSON)
}

func controllerManagerConfigHash(t *testing.T, config *v1alpha1.SpireServerSpec, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, tlsProfileSpec *configv1.TLSProfileSpec) string {
	t.Helper()

	yamlStr, err := generateSpireControllerManagerConfigYaml(config, ztwim, tlsProfileSpec)
	if err != nil {
		t.Fatalf("generate controller manager config yaml: %v", err)
	}

	return generateConfigHashFromString(yamlStr)
}

func TestSpireServerConfigHashConsistentWithOperandTLSConfig(t *testing.T) {
	config := createValidConfig()
	ztwim := tlsHashTestServerZTWIM()

	// Test that hash is consistent as long as the operand TLS config is the same
	tests := []struct {
		name           string
		tlsProfileSpec *configv1.TLSProfileSpec
	}{
		{name: "nil operand profile", tlsProfileSpec: nil},
		{name: "partial operand profile", tlsProfileSpec: partialTLSProfileSpec()},
		{name: "full operand profile", tlsProfileSpec: fullTLSProfileSpec()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hash1 := serverConfigHash(t, config, ztwim, tt.tlsProfileSpec)
			hash2 := serverConfigHash(t, config, ztwim, tt.tlsProfileSpec)
			hash3 := serverConfigHash(t, config, ztwim, tt.tlsProfileSpec)

			if hash1 != hash2 || hash2 != hash3 {
				t.Fatalf("expected identical server config hash, got %q, %q, %q", hash1, hash2, hash3)
			}
		})
	}

	// Test that hash is different if the operand TLS config is different
	nilHash := serverConfigHash(t, config, ztwim, nil)
	partialHash := serverConfigHash(t, config, ztwim, partialTLSProfileSpec())
	fullHash := serverConfigHash(t, config, ztwim, fullTLSProfileSpec())

	if nilHash == partialHash || partialHash == fullHash || nilHash == fullHash {
		t.Fatalf("expected distinct hashes for nil/partial/full profiles, got nil=%q partial=%q full=%q", nilHash, partialHash, fullHash)
	}
}

func TestSpireControllerManagerConfigHashConsistentWithOperandTLSConfig(t *testing.T) {
	config := createValidConfig()
	ztwim := tlsHashTestServerZTWIM()

	// Test that hash is consistent as long as the operand TLS config is the same
	tests := []struct {
		name           string
		tlsProfileSpec *configv1.TLSProfileSpec
	}{
		{name: "nil operand profile", tlsProfileSpec: nil},
		{name: "partial operand profile", tlsProfileSpec: partialTLSProfileSpec()},
		{name: "full operand profile", tlsProfileSpec: fullTLSProfileSpec()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hash1 := controllerManagerConfigHash(t, config, ztwim, tt.tlsProfileSpec)
			hash2 := controllerManagerConfigHash(t, config, ztwim, tt.tlsProfileSpec)
			hash3 := controllerManagerConfigHash(t, config, ztwim, tt.tlsProfileSpec)

			if hash1 != hash2 || hash2 != hash3 {
				t.Fatalf("expected identical controller manager config hash, got %q, %q, %q", hash1, hash2, hash3)
			}
		})
	}

	// Test that hash is different if the operand TLS config is different
	nilHash := controllerManagerConfigHash(t, config, ztwim, nil)
	partialHash := controllerManagerConfigHash(t, config, ztwim, partialTLSProfileSpec())
	fullHash := controllerManagerConfigHash(t, config, ztwim, fullTLSProfileSpec())

	if nilHash == partialHash || partialHash == fullHash || nilHash == fullHash {
		t.Fatalf("expected distinct hashes for nil/partial/full profiles, got nil=%q partial=%q full=%q", nilHash, partialHash, fullHash)
	}
}

func TestDownstreamConfigMapGeneration(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", nestedTestNamespace)
	server, parent := nestedFixture()
	baseline := server.DeepCopy()
	baseline.Spec.NodeAttestor = nil
	local := generateServerConfMap(&baseline.Spec, parent, nil)
	firstCM, err := generateSpireServerConfigMap(&server.Spec, parent, nil)
	if err != nil {
		t.Fatal(err)
	}
	firstHash := generateConfigHashFromString(firstCM.Data[utils.SpireServerConfigKey])
	server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[0].Name = nestedTestReplacement
	changedCM, err := generateSpireServerConfigMap(&server.Spec, parent, nil)
	if err != nil {
		t.Fatal(err)
	}
	changedHash := generateConfigHashFromString(changedCM.Data[utils.SpireServerConfigKey])
	if changedHash == firstHash {
		t.Fatal("cluster-name change did not change config hash")
	}
	clusters := buildAttestorClusters(&server.Spec, parent)
	if !reflect.DeepEqual(clusters[0], buildAttestorClusters(&baseline.Spec, parent)[0]) {
		t.Fatal("local attestor changed")
	}
	remote := clusters[1][nestedTestReplacement].(map[string]interface{})
	if remote["kube_config_file"] != "/run/spire/kubeconfigs/replacement/kubeconfig" {
		t.Fatalf("unexpected kubeconfig path: %v", remote["kube_config_file"])
	}
	if !reflect.DeepEqual(remote["service_account_allow_list"], []string{"test-operator:spire-server"}) || !reflect.DeepEqual(remote["audience"], []string{"spire-server"}) {
		t.Fatal("incorrect remote attestor")
	}
	server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters = append(server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters, v1alpha1.DownstreamCluster{Name: "aaa"})
	ordered := generateServerConfMap(&server.Spec, parent, nil)
	server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[0], server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[1] = server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[1], server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[0]
	if !reflect.DeepEqual(ordered, generateServerConfMap(&server.Spec, parent, nil)) {
		t.Fatal("order-only config churn")
	}
	server.Spec.NodeAttestor = nil
	if !reflect.DeepEqual(local, generateServerConfMap(&server.Spec, parent, nil)) {
		t.Fatal("remove last did not restore local config")
	}
}

func upstreamTestServer() *v1alpha1.SpireServer {
	config := createValidConfig()
	config.Persistence = v1alpha1.Persistence{Size: "1Gi", AccessMode: "ReadWriteOnce"}
	config.UpstreamAuthority = &v1alpha1.UpstreamAuthorityConfig{Spire: &v1alpha1.UpstreamAuthoritySpire{ServerAddress: "upstream.example.org", TrustBundleSecret: "upstream-bundle"}}
	return &v1alpha1.SpireServer{ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "server-uid"}, Spec: *config}
}

func upstreamTestParent() *v1alpha1.ZeroTrustWorkloadIdentityManager {
	return &v1alpha1.ZeroTrustWorkloadIdentityManager{Spec: v1alpha1.ZeroTrustWorkloadIdentityManagerSpec{TrustDomain: "example.org", ClusterName: "downstream", BundleConfigMap: "spire-bundle"}}
}

func TestUpstreamAgentConfiguration(t *testing.T) {
	server, parent := upstreamTestServer(), upstreamTestParent()
	cm, err := generateUpstreamAgentConfigMap(server, parent)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]interface{}
	if err := json.Unmarshal([]byte(cm.Data[upstreamAgentConfigKey]), &config); err != nil {
		t.Fatal(err)
	}
	agent := config["agent"].(map[string]interface{})
	for key, expected := range map[string]interface{}{"server_address": "upstream.example.org", "server_port": float64(443), "socket_path": upstreamAgentSocketPath, "trust_domain": "example.org", "trust_bundle_path": upstreamAgentBundleDir + "/bundle.crt", "data_dir": upstreamAgentDataDir} {
		if agent[key] != expected {
			t.Errorf("%s=%v, want %v", key, agent[key], expected)
		}
	}
	plugins := config["plugins"].(map[string]interface{})
	pluginData := func(kind, name string) map[string]interface{} {
		return plugins[kind].([]interface{})[0].(map[string]interface{})[name].(map[string]interface{})["plugin_data"].(map[string]interface{})
	}
	if pluginData("NodeAttestor", "k8s_psat")["cluster"] != "downstream" || pluginData("NodeAttestor", "k8s_psat")["token_path"] != upstreamAgentTokenDir+"/"+upstreamAgentTokenName {
		t.Fatal("invalid PSAT configuration")
	}
	if pluginData("KeyManager", "disk")["directory"] != upstreamAgentDataDir || pluginData("WorkloadAttestor", "unix")["discover_workload_path"] != true {
		t.Fatal("invalid key or workload attestor")
	}
	if config["health_checks"].(map[string]interface{})["bind_port"] != float64(upstreamAgentHealthPort) {
		t.Fatal("health port mismatch")
	}
	plugin := buildUpstreamAuthorityPlugin(server.Spec.UpstreamAuthority)[0][pluginNameSpire].(map[string]interface{})["plugin_data"].(map[string]interface{})
	if plugin["workload_api_socket"] != agent["socket_path"] || plugin["server_address"] != agent["server_address"] || plugin["server_port"] != int32(443) {
		t.Fatal("server and agent configuration mismatch")
	}
	hash := generateConfigHashFromString(cm.Data[upstreamAgentConfigKey])
	server.Spec.UpstreamAuthority.Spire.ServerAddress = "replacement.example.org"
	server.Spec.UpstreamAuthority.Spire.ServerPort = 8443
	updated, err := generateUpstreamAgentConfigMap(server, parent)
	if err != nil {
		t.Fatal(err)
	}
	nextHash := generateConfigHashFromString(updated.Data[upstreamAgentConfigKey])
	before := GenerateSpireServerStatefulSet(&server.Spec, "", "", hash, "")
	after := GenerateSpireServerStatefulSet(&server.Spec, "", "", nextHash, "")
	if hash == nextHash || !needsUpdate(*before, *after) {
		t.Fatal("changed configuration does not roll StatefulSet")
	}
	if err := validateUpstreamAuthority(server.Spec.UpstreamAuthority); err != nil {
		t.Fatal(err)
	}
}

func TestReconcileUpstreamAgentConfigMap(t *testing.T) {
	for _, scenario := range []string{"create", "no-op", "update", "conflict", "get-error", "create-error", "update-error", "unowned", "create-only"} {
		t.Run(scenario, func(t *testing.T) {
			server, parent := upstreamTestServer(), upstreamTestParent()
			fake := &fakes.FakeCustomCtrlClient{}
			r := newTestReconciler(fake)
			if err := v1alpha1.AddToScheme(r.scheme); err != nil {
				t.Fatal(err)
			}
			existing, err := generateUpstreamAgentConfigMap(server, parent)
			if err != nil {
				t.Fatal(err)
			}
			existing.OwnerReferences = []metav1.OwnerReference{{UID: server.UID, Controller: boolPtr(true)}}
			existing.ResourceVersion = "1"
			if scenario != "no-op" {
				existing.Data[upstreamAgentConfigKey] = "old-config"
			}
			if scenario == "unowned" {
				existing.OwnerReferences = nil
			}
			fake.GetStub = func(_ context.Context, _ client.ObjectKey, obj client.Object) error {
				if scenario == "create" || scenario == "create-error" {
					return kerrors.NewNotFound(corev1.Resource("configmaps"), upstreamAgentName)
				}
				if scenario == "get-error" {
					return errors.New("read failed")
				}
				*obj.(*corev1.ConfigMap) = *existing.DeepCopy()
				return nil
			}
			fake.CreateStub = func(_ context.Context, obj client.Object, _ ...client.CreateOption) error {
				if scenario == "create-error" {
					return errors.New("create failed")
				}
				if !metav1.IsControlledBy(obj, server) {
					t.Fatal("created config lacks owner")
				}
				return nil
			}
			calls := 0
			fake.UpdateStub = func(_ context.Context, obj client.Object, _ ...client.UpdateOption) error {
				calls++
				if scenario == "update-error" {
					return errors.New("update failed")
				}
				if scenario == "conflict" && calls == 1 {
					existing.ResourceVersion = "2"
					return kerrors.NewConflict(corev1.Resource("configmaps"), upstreamAgentName, errors.New("stale"))
				}
				if obj.GetResourceVersion() != existing.ResourceVersion {
					t.Fatal("retry did not use fresh resourceVersion")
				}
				existing = obj.(*corev1.ConfigMap).DeepCopy()
				return nil
			}
			hash, err := r.reconcileUpstreamAgentConfigMap(context.Background(), server, parent, scenario == "create-only")
			wantErr := strings.HasSuffix(scenario, "error") || scenario == "unowned"
			if (err != nil) != wantErr {
				t.Fatalf("error=%v, wantError=%v", err, wantErr)
			}
			if scenario == "conflict" && calls != 2 {
				t.Fatalf("expected conflict retry, got %d writes", calls)
			}
			if (scenario == "no-op" || scenario == "create-only" || scenario == "unowned") && calls != 0 {
				t.Fatal("unexpected write")
			}
			if !wantErr && hash == "" {
				t.Fatal("missing config hash")
			}
			if scenario == "create-only" && hash != generateConfigHashFromString("old-config") {
				t.Fatal("create-only returned unapplied configuration hash")
			}
		})
	}
}

func boolPtr(value bool) *bool { return &value }

func TestCleanupUpstreamConfigMap(t *testing.T) {
	for _, scenario := range []string{"owned", "unowned", "not-found", "create-only", "get-error", "delete-error", "delete-not-found", "delete-conflict"} {
		t.Run(scenario, func(t *testing.T) {
			server := upstreamTestServer()
			fake := &fakes.FakeCustomCtrlClient{}
			r := newTestReconciler(fake)
			fake.GetStub = func(_ context.Context, key client.ObjectKey, obj client.Object) error {
				if key.Name != upstreamAgentName {
					t.Fatal("cleanup read unrelated object")
				}
				if scenario == "not-found" {
					return kerrors.NewNotFound(corev1.Resource("configmaps"), key.Name)
				}
				if scenario == "get-error" {
					return errors.New("get failed")
				}
				cm := obj.(*corev1.ConfigMap)
				cm.Name, cm.UID, cm.ResourceVersion = upstreamAgentName, "cm-uid", "5"
				if scenario != "unowned" {
					cm.OwnerReferences = []metav1.OwnerReference{{UID: server.UID, Controller: boolPtr(true)}}
				}
				return nil
			}
			fake.DeleteStub = func(_ context.Context, obj client.Object, opts ...client.DeleteOption) error {
				if _, ok := obj.(*corev1.ConfigMap); !ok {
					t.Fatal("cleanup attempted deleting non-ConfigMap")
				}
				options := &client.DeleteOptions{}
				for _, option := range opts {
					option.ApplyToDelete(options)
				}
				if options.Preconditions == nil || *options.Preconditions.UID != "cm-uid" || *options.Preconditions.ResourceVersion != "5" {
					t.Fatal("missing deletion race preconditions")
				}
				switch scenario {
				case "delete-not-found":
					return kerrors.NewNotFound(corev1.Resource("configmaps"), obj.GetName())
				case "delete-error":
					return errors.New("delete failed")
				case "delete-conflict":
					return kerrors.NewConflict(corev1.Resource("configmaps"), obj.GetName(), errors.New("changed owner"))
				}
				return nil
			}
			err := r.cleanupUpstreamAgentConfigMap(context.Background(), server, scenario == "create-only")
			wantErr := strings.HasSuffix(scenario, "error") || scenario == "delete-conflict"
			if (err != nil) != wantErr {
				t.Fatalf("error=%v, wantError=%v", err, wantErr)
			}
			if (scenario == "unowned" || scenario == "not-found" || scenario == "create-only") && fake.DeleteCallCount() != 0 {
				t.Fatal("unexpected deletion")
			}
		})
	}
}

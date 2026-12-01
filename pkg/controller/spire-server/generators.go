package spire_server

import (
	"time"

	configv1 "github.com/openshift/api/config/v1"
	routev1 "github.com/openshift/api/route/v1"
	securityv1 "github.com/openshift/api/security/v1"
	spiffev1alpha "github.com/spiffe/spire-controller-manager/api/v1alpha1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"

	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/operator/assets"
	pkgtls "github.com/openshift/zero-trust-workload-identity-manager/pkg/tls"
)

const (
	defaultCaKeyType = "rsa-2048"

	// Upstream Authority plugin names
	pluginNameUpstreamAuthority = "UpstreamAuthority"
	pluginNameCertManager       = "cert-manager"
	pluginNameVault             = "vault"

	// Upstream Authority defaults
	defaultIssuerKind      = "Issuer"
	defaultIssuerGroup     = "cert-manager.io"
	defaultPKIMountPoint   = "pki"
	defaultK8sAuthMount    = "kubernetes"
	vaultTokenPath         = "/var/run/secrets/tokens/vault"
	vaultTokenMountDir     = "/var/run/secrets/tokens"
	vaultTokenFileName     = "vault"
	upstreamCAMountPath    = "/run/spire/upstream-ca"
	upstreamCACertFileName = "ca.crt"

	// defaultControllerManagerGCInterval is the documented spire-controller-manager
	// default. GCInterval is a non-pointer time.Duration without omitempty, so
	// leaving it unset serializes as gcInterval: 0
	// See https://github.com/spiffe/spire-controller-manager/issues/698
	defaultControllerManagerGCInterval = 10 * time.Second
)

const (
	spireServerStatefulSetSpireServerConfigHashAnnotationKey            = "ztwim.openshift.io/spire-server-config-hash"
	spireServerStatefulSetSpireControllerManagerConfigHashAnnotationKey = "ztwim.openshift.io/spire-controller-manager-config-hash"
	spireServerHealthPort                                               = "server-healthz"
	spireCtrlMgrHealthPort                                              = "ctrlmgr-healthz"
)

const (
	// DBTLSMountPath is the fixed mount path for database TLS certificates
	DBTLSMountPath = "/run/spire/db/certs"
)

func getSpireServerServiceAccount(customLabels map[string]string) *corev1.ServiceAccount {
	sa := utils.DecodeServiceAccountObjBytes(assets.MustAsset(utils.SpireServerServiceAccountAssetName))
	sa.Labels = utils.SpireServerLabels(customLabels)
	sa.Namespace = utils.GetOperatorNamespace()
	return sa
}
func getSpireServerService(config *v1alpha1.SpireServerSpec) *corev1.Service {
	svc := utils.DecodeServiceObjBytes(assets.MustAsset(utils.SpireServerServiceAssetName))
	svc.Labels = utils.SpireServerLabels(config.Labels)
	svc.Namespace = utils.GetOperatorNamespace()
	svc.Spec.Selector = map[string]string{
		"app.kubernetes.io/name":     "spire-server",
		"app.kubernetes.io/instance": utils.StandardInstance,
	}

	// Conditionally add federation support based on configuration
	if config.Federation != nil {
		// Add service CA annotation for internal communication (Route to Pod)
		if svc.Annotations == nil {
			svc.Annotations = make(map[string]string)
		}
		svc.Annotations[utils.ServiceCAAnnotationKey] = utils.SpireServerServingCertName

		// Add federation port
		svc.Spec.Ports = append(svc.Spec.Ports, corev1.ServicePort{
			Name:       "federation",
			Port:       8443,
			TargetPort: intstr.FromInt(8443),
			Protocol:   corev1.ProtocolTCP,
		})
	} else {
		// Remove service CA annotation if federation is not configured
		if svc.Annotations != nil {
			delete(svc.Annotations, utils.ServiceCAAnnotationKey)
		}

		// Remove federation port if it exists
		filteredPorts := []corev1.ServicePort{}
		for _, port := range svc.Spec.Ports {
			if port.Name != "federation" {
				filteredPorts = append(filteredPorts, port)
			}
		}
		svc.Spec.Ports = filteredPorts
	}

	return svc
}
func getSpireControllerManagerWebhookService(customLabels map[string]string) *corev1.Service {
	svc := utils.DecodeServiceObjBytes(assets.MustAsset(utils.SpireControllerManagerWebhookServiceAssetName))
	svc.Labels = utils.SpireControllerManagerLabels(customLabels)
	svc.Namespace = utils.GetOperatorNamespace()
	svc.Spec.Selector = map[string]string{
		"app.kubernetes.io/name":     "spire-controller-manager",
		"app.kubernetes.io/instance": utils.StandardInstance,
	}
	return svc
}
func getSpireServerClusterRole(customLabels map[string]string) *rbacv1.ClusterRole {
	cr := utils.DecodeClusterRoleObjBytes(assets.MustAsset(utils.SpireServerClusterRoleAssetName))
	cr.Labels = utils.SpireServerLabels(customLabels)
	return cr
}
func getSpireServerClusterRoleBinding(customLabels map[string]string) *rbacv1.ClusterRoleBinding {
	crb := utils.DecodeClusterRoleBindingObjBytes(assets.MustAsset(utils.SpireServerClusterRoleBindingAssetName))
	crb.Labels = utils.SpireServerLabels(customLabels)
	// Update the subject namespace
	for i := range crb.Subjects {
		crb.Subjects[i].Namespace = utils.GetOperatorNamespace()
	}
	return crb
}
func getSpireBundleRole(customLabels map[string]string) *rbacv1.Role {
	role := utils.DecodeRoleObjBytes(assets.MustAsset(utils.SpireBundleRoleAssetName))
	role.Labels = utils.SpireServerLabels(customLabels)
	role.Namespace = utils.GetOperatorNamespace()
	return role
}
func getSpireBundleRoleBinding(customLabels map[string]string) *rbacv1.RoleBinding {
	rb := utils.DecodeRoleBindingObjBytes(assets.MustAsset(utils.SpireBundleRoleBindingAssetName))
	rb.Labels = utils.SpireServerLabels(customLabels)
	rb.Namespace = utils.GetOperatorNamespace()
	// Update the subject namespace
	for i := range rb.Subjects {
		rb.Subjects[i].Namespace = utils.GetOperatorNamespace()
	}
	return rb
}
func getSpireControllerManagerClusterRole(customLabels map[string]string) *rbacv1.ClusterRole {
	cr := utils.DecodeClusterRoleObjBytes(assets.MustAsset(utils.SpireControllerManagerClusterRoleAssetName))
	cr.Labels = utils.SpireControllerManagerLabels(customLabels)
	return cr
}
func getSpireControllerManagerClusterRoleBinding(customLabels map[string]string) *rbacv1.ClusterRoleBinding {
	crb := utils.DecodeClusterRoleBindingObjBytes(assets.MustAsset(utils.SpireControllerManagerClusterRoleBindingAssetName))
	crb.Labels = utils.SpireControllerManagerLabels(customLabels)
	// Update the subject namespace
	for i := range crb.Subjects {
		crb.Subjects[i].Namespace = utils.GetOperatorNamespace()
	}
	return crb
}
func getSpireControllerManagerLeaderElectionRole(customLabels map[string]string) *rbacv1.Role {
	role := utils.DecodeRoleObjBytes(assets.MustAsset(utils.SpireControllerManagerLeaderElectionRoleAssetName))
	role.Labels = utils.SpireControllerManagerLabels(customLabels)
	role.Namespace = utils.GetOperatorNamespace()
	return role
}
func getSpireControllerManagerLeaderElectionRoleBinding(customLabels map[string]string) *rbacv1.RoleBinding {
	rb := utils.DecodeRoleBindingObjBytes(assets.MustAsset(utils.SpireControllerManagerLeaderElectionRoleBindingAssetName))
	rb.Labels = utils.SpireControllerManagerLabels(customLabels)
	rb.Namespace = utils.GetOperatorNamespace()
	// Update the subject namespace
	for i := range rb.Subjects {
		rb.Subjects[i].Namespace = utils.GetOperatorNamespace()
	}
	return rb
}
func getExternalSecretRefFromServer(server *v1alpha1.SpireServer) string {
	if server.Spec.Federation == nil {
		return ""
	}
	if server.Spec.Federation.BundleEndpoint.HttpsWeb == nil {
		return ""
	}
	if server.Spec.Federation.BundleEndpoint.HttpsWeb.ServingCert == nil {
		return ""
	}
	return server.Spec.Federation.BundleEndpoint.HttpsWeb.ServingCert.ExternalSecretRef
}
func getSpireServerExternalCertRole(customLabels map[string]string) *rbacv1.Role {
	role := utils.DecodeRoleObjBytes(assets.MustAsset(utils.SpireServerExternalCertRoleAssetName))
	role.Labels = utils.SpireServerLabels(customLabels)
	role.Namespace = utils.GetOperatorNamespace()
	return role
}
func getSpireServerExternalCertRoleBinding(customLabels map[string]string) *rbacv1.RoleBinding {
	rb := utils.DecodeRoleBindingObjBytes(assets.MustAsset(utils.SpireServerExternalCertRoleBindingAssetName))
	rb.Labels = utils.SpireServerLabels(customLabels)
	rb.Namespace = utils.GetOperatorNamespace()
	// Note: subjects namespace (openshift-ingress) is already set in the template
	return rb
}
func getSpireControllerManagerValidatingWebhookConfiguration(customLabels map[string]string) *admissionregistrationv1.ValidatingWebhookConfiguration {
	webhook := utils.DecodeValidatingWebhookConfigurationByBytes(assets.MustAsset(utils.SpireControllerManagerValidatingWebhookConfigurationAssetName))
	webhook.Labels = utils.SpireControllerManagerLabels(customLabels)
	// Update webhook service namespaces dynamically
	for i := range webhook.Webhooks {
		if webhook.Webhooks[i].ClientConfig.Service != nil {
			webhook.Webhooks[i].ClientConfig.Service.Namespace = utils.GetOperatorNamespace()
		}
	}
	return webhook
}

type ControllerManagerConfigYAML struct {
	Kind                                  string            `json:"kind"`
	APIVersion                            string            `json:"apiVersion"`
	Metadata                              metav1.ObjectMeta `json:"metadata"`
	spiffev1alpha.ControllerManagerConfig `json:",inline"`
	TLSConfig                             map[string]interface{} `json:"tlsConfig,omitempty"`
}

func generateSpireServerConfigMap(config *v1alpha1.SpireServerSpec, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, tlsProfileSpec *configv1.TLSProfileSpec) (*corev1.ConfigMap, error) {
	if config == nil {
		return nil, fmt.Errorf("config is nil")
	}
	if ztwim.Spec.TrustDomain == "" {
		return nil, fmt.Errorf("trust_domain is empty")
	}
	if ztwim.Spec.BundleConfigMap == "" {
		return nil, fmt.Errorf("bundle configmap is empty")
	}
	confMap := generateServerConfMap(config, ztwim, tlsProfileSpec)
	confJSON, err := marshalToJSON(confMap)
	if err != nil {
		return nil, err
	}

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "spire-server",
			Namespace: utils.GetOperatorNamespace(),
			Labels:    utils.SpireServerLabels(config.Labels),
		},
		Data: map[string]string{
			utils.SpireServerConfigKey: string(confJSON),
		},
	}

	return cm, nil
}

// generateServerConfMap builds the server.conf structure as a Go map
func generateServerConfMap(config *v1alpha1.SpireServerSpec, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, tlsProfileSpec *configv1.TLSProfileSpec) map[string]interface{} {
	// Build the server config
	serverConfig := map[string]interface{}{
		"audit_log_enabled": false,
		"bind_address":      "0.0.0.0",
		"bind_port":         "8081",
		"ca_key_type":       getCAKeyType(config.CAKeyType),
		"ca_subject": []map[string]interface{}{
			{
				"common_name":  config.CASubject.CommonName,
				"country":      []string{config.CASubject.Country},
				"organization": []string{config.CASubject.Organization},
			},
		},
		"ca_ttl":                config.CAValidity,
		"data_dir":              "/run/spire/data",
		"default_jwt_svid_ttl":  config.DefaultJWTValidity,
		"default_x509_svid_ttl": config.DefaultX509Validity,
		"jwt_issuer":            config.JwtIssuer,
		"log_level":             utils.GetLogLevelFromString(config.LogLevel),
		"log_format":            utils.GetLogFormatFromString(config.LogFormat),
		"trust_domain":          ztwim.Spec.TrustDomain,
	}

	if tlsCfg := pkgtls.GetTLSConfigForSpiffeSpire(tlsProfileSpec); tlsCfg != nil {
		serverConfig[utils.TLSConfigKey] = tlsCfg
	}

	// Only add jwt_key_type if it's explicitly set
	if config.JWTKeyType != "" {
		serverConfig["jwt_key_type"] = config.JWTKeyType
	}

	configMap := map[string]interface{}{
		"health_checks": map[string]interface{}{
			"bind_address":     "0.0.0.0",
			"bind_port":        "8080",
			"listener_enabled": true,
			"live_path":        "/live",
			"ready_path":       "/ready",
		},
		"plugins": map[string]interface{}{
			"DataStore": []map[string]interface{}{
				{
					"sql": map[string]interface{}{
						"plugin_data": buildDataStorePluginData(config.Datastore),
					},
				},
			},
			"KeyManager": []map[string]interface{}{
				{
					"disk": map[string]interface{}{
						"plugin_data": map[string]interface{}{
							"keys_path": "/run/spire/data/keys.json",
						},
					},
				},
			},
			"NodeAttestor": []map[string]interface{}{
				{
					"k8s_psat": map[string]interface{}{
						"plugin_data": map[string]interface{}{
							"clusters": []map[string]interface{}{
								{
									ztwim.Spec.ClusterName: map[string]interface{}{
										"allowed_node_label_keys": []string{},
										"allowed_pod_label_keys":  []string{},
										"audience":                []string{"spire-server"},
										"service_account_allow_list": []string{
											fmt.Sprintf("%s:spire-agent", utils.GetOperatorNamespace()),
										},
									},
								},
							},
						},
					},
				},
			},
			"Notifier": []map[string]interface{}{
				{
					"k8sbundle": map[string]interface{}{
						"plugin_data": map[string]interface{}{
							"config_map": ztwim.Spec.BundleConfigMap,
							"namespace":  utils.GetOperatorNamespace(),
						},
					},
				},
			},
		},
		"server": serverConfig,
		"telemetry": map[string]interface{}{
			"Prometheus": map[string]interface{}{
				"host": "0.0.0.0",
				"port": "9402",
			},
		},
	}

	// Add federation configuration if present (inside server section)
	if config.Federation != nil {
		serverSection := configMap["server"].(map[string]interface{})
		serverSection["federation"] = generateFederationConfig(config.Federation)
	}

	if config.UpstreamAuthority != nil {
		if uaPlugin := buildUpstreamAuthorityPlugin(config.UpstreamAuthority); uaPlugin != nil {
			plugins := configMap["plugins"].(map[string]interface{})
			plugins[pluginNameUpstreamAuthority] = uaPlugin
		}
	}

	return configMap
}

func buildUpstreamAuthorityPlugin(ua *v1alpha1.UpstreamAuthorityConfig) []map[string]interface{} {
	if ua.CertManager != nil {
		return []map[string]interface{}{
			{
				pluginNameCertManager: map[string]interface{}{
					"plugin_data": buildCertManagerPluginData(ua.CertManager),
				},
			},
		}
	}
	if ua.Vault != nil {
		return []map[string]interface{}{
			{
				pluginNameVault: map[string]interface{}{
					"plugin_data": buildVaultPluginData(ua.Vault),
				},
			},
		}
	}
	return nil
}

func buildCertManagerPluginData(cm *v1alpha1.UpstreamAuthorityCertManager) map[string]interface{} {
	issuerKind := cm.IssuerKind
	if issuerKind == "" {
		issuerKind = defaultIssuerKind
	}
	issuerGroup := cm.IssuerGroup
	if issuerGroup == "" {
		issuerGroup = defaultIssuerGroup
	}
	return map[string]interface{}{
		"issuer_name":  cm.IssuerName,
		"issuer_kind":  issuerKind,
		"issuer_group": issuerGroup,
		"namespace":    cm.Namespace,
	}
}

func buildVaultPluginData(v *v1alpha1.UpstreamAuthorityVault) map[string]interface{} {
	pkiMountPoint := v.PKIMountPoint
	if pkiMountPoint == "" {
		pkiMountPoint = defaultPKIMountPoint
	}

	pluginData := map[string]interface{}{
		"vault_addr":      v.VaultAddr,
		"pki_mount_point": pkiMountPoint,
	}

	if v.CACertSecretRef != nil {
		pluginData["ca_cert_path"] = upstreamCAMountPath + "/" + upstreamCACertFileName
	}

	pluginData["insecure_skip_verify"] = v.InsecureSkipVerify

	if v.VaultNamespace != "" {
		pluginData["namespace"] = v.VaultNamespace
	}

	if v.K8sAuth != nil {
		k8sAuthMountPoint := v.K8sAuth.K8sAuthMountPoint
		if k8sAuthMountPoint == "" {
			k8sAuthMountPoint = defaultK8sAuthMount
		}
		pluginData["k8s_auth"] = map[string]interface{}{
			"k8s_auth_mount_point": k8sAuthMountPoint,
			"k8s_auth_role_name":   v.K8sAuth.K8sAuthRoleName,
			"token_path":           vaultTokenPath,
		}
	}

	return pluginData
}

// generateFederationConfig generates the federation configuration for SPIRE server
func generateFederationConfig(federation *v1alpha1.FederationConfig) map[string]interface{} {
	federationConf := map[string]interface{}{
		"bundle_endpoint": generateBundleEndpointConfig(&federation.BundleEndpoint),
	}

	// Add federates_with configuration if present
	if len(federation.FederatesWith) > 0 {
		federatesWith := make(map[string]interface{})
		for _, fedTrust := range federation.FederatesWith {
			trustConfig := map[string]interface{}{
				"bundle_endpoint_url": fedTrust.BundleEndpointUrl,
			}

			// Add bundle endpoint profile configuration
			switch fedTrust.BundleEndpointProfile {
			case v1alpha1.HttpsSpiffeProfile:
				trustConfig["bundle_endpoint_profile"] = map[string]interface{}{
					"https_spiffe": map[string]interface{}{
						"endpoint_spiffe_id": fedTrust.EndpointSpiffeId,
					},
				}
			case v1alpha1.HttpsWebProfile:
				trustConfig["bundle_endpoint_profile"] = map[string]interface{}{
					"https_web": map[string]interface{}{},
				}
			}

			federatesWith[fedTrust.TrustDomain] = trustConfig
		}
		federationConf["federates_with"] = federatesWith
	}

	return federationConf
}

// generateBundleEndpointConfig generates the bundle endpoint configuration
func generateBundleEndpointConfig(bundleEndpoint *v1alpha1.BundleEndpointConfig) map[string]interface{} {
	endpointConfig := map[string]interface{}{
		"address": "0.0.0.0",
		"port":    8443,
	}

	// Add refresh hint (default to 300 seconds if not specified)
	refreshHint := bundleEndpoint.RefreshHint
	if refreshHint == 0 {
		refreshHint = 300
	}
	endpointConfig["refresh_hint"] = fmt.Sprintf("%ds", refreshHint)

	// Configure profile-specific settings
	// According to SPIRE docs, profile-specific config should be nested under profile blocks
	switch bundleEndpoint.Profile {
	case v1alpha1.HttpsSpiffeProfile:
		// For https_spiffe, SPIRE uses its own SVID for TLS authentication
		// profile "https_spiffe" { }
		endpointConfig["profile"] = map[string]interface{}{
			"https_spiffe": map[string]interface{}{},
		}
	case v1alpha1.HttpsWebProfile:
		// Configure https_web profile
		// profile "https_web" { acme { ... } or serving_cert_file { ... } }
		httpsWebProfile := map[string]interface{}{}

		if bundleEndpoint.HttpsWeb != nil {
			if bundleEndpoint.HttpsWeb.Acme != nil {
				httpsWebProfile["acme"] = map[string]interface{}{
					"directory_url": bundleEndpoint.HttpsWeb.Acme.DirectoryUrl,
					"domain_name":   bundleEndpoint.HttpsWeb.Acme.DomainName,
					"email":         bundleEndpoint.HttpsWeb.Acme.Email,
					"tos_accepted":  utils.StringToBool(bundleEndpoint.HttpsWeb.Acme.TosAccepted),
				}
			} else if bundleEndpoint.HttpsWeb.ServingCert != nil {
				// Default fileSyncInterval to 3600 seconds if not specified
				fileSyncInterval := bundleEndpoint.HttpsWeb.ServingCert.FileSyncInterval
				if fileSyncInterval == 0 {
					fileSyncInterval = 3600
				}

				servingCertFile := map[string]interface{}{
					"cert_file_path":     "/run/spire/server-tls/tls.crt",
					"key_file_path":      "/run/spire/server-tls/tls.key",
					"file_sync_interval": fmt.Sprintf("%ds", fileSyncInterval),
				}
				httpsWebProfile["serving_cert_file"] = servingCertFile
			}
		}

		endpointConfig["profile"] = map[string]interface{}{
			"https_web": httpsWebProfile,
		}
	}

	return endpointConfig
}

// marshalToJSON marshals a map to JSON with indentation
func marshalToJSON(data map[string]interface{}) ([]byte, error) {
	jsonBytes, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal server.conf: %w", err)
	}
	return jsonBytes, nil
}

// generateConfigHash returns a SHA256 hex string of the trimmed input string
func generateConfigHashFromString(data string) string {
	normalized := strings.TrimSpace(data) // Removes leading/trailing whitespace and newlines
	return generateConfigHash([]byte(normalized))
}

// generateConfigHash returns a SHA256 hex string of the trimmed input bytes
func generateConfigHash(data []byte) string {
	normalized := strings.TrimSpace(string(data)) // Convert to string, trim, convert back to bytes
	hash := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(hash[:])
}

// getCAKeyType returns the CA key type from config, defaulting to "rsa-2048" if not set
func getCAKeyType(keyType string) string {
	if keyType == "" {
		return defaultCaKeyType
	}
	return keyType
}

// buildDataStorePluginData builds the plugin_data map for the DataStore plugin
func buildDataStorePluginData(datastore v1alpha1.DataStore) map[string]interface{} {
	pluginData := map[string]interface{}{
		"connection_string": datastore.ConnectionString,
		"database_type":     datastore.DatabaseType,
	}

	if datastore.MaxOpenConns > 0 {
		pluginData["max_open_conns"] = datastore.MaxOpenConns
	}

	if datastore.MaxIdleConns > 0 {
		pluginData["max_idle_conns"] = datastore.MaxIdleConns
	}
	if datastore.DisableMigration != "" {
		pluginData["disable_migration"] = utils.StringToBool(datastore.DisableMigration)
	}

	if datastore.ConnMaxLifetime > 0 {
		pluginData["conn_max_lifetime"] = fmt.Sprintf("%ds", datastore.ConnMaxLifetime)
	}
	return pluginData
}

func generateControllerManagerConfig(config *v1alpha1.SpireServerSpec, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, tlsProfileSpec *configv1.TLSProfileSpec) (*ControllerManagerConfigYAML, error) {
	if ztwim.Spec.TrustDomain == "" {
		return nil, errors.New("trust_domain is empty")
	}
	if ztwim.Spec.ClusterName == "" {
		return nil, errors.New("cluster name is empty")
	}
	cmConfig := &ControllerManagerConfigYAML{
		Kind:       "ControllerManagerConfig",
		APIVersion: "spire.spiffe.io/v1alpha1",
		Metadata: metav1.ObjectMeta{
			Name:      "spire-controller-manager",
			Namespace: utils.GetOperatorNamespace(),
			Labels:    utils.SpireControllerManagerLabels(config.Labels),
		},
		ControllerManagerConfig: spiffev1alpha.ControllerManagerConfig{
			ClusterName: ztwim.Spec.ClusterName,
			TrustDomain: ztwim.Spec.TrustDomain,
			ControllerManagerConfigurationSpec: spiffev1alpha.ControllerManagerConfigurationSpec{
				Metrics: spiffev1alpha.ControllerMetrics{
					BindAddress: "0.0.0.0:8082",
				},
				Health: spiffev1alpha.ControllerHealth{
					HealthProbeBindAddress: "0.0.0.0:8083",
				},
				EntryIDPrefix:    ztwim.Spec.ClusterName,
				WatchClassless:   false,
				ClassName:        "zero-trust-workload-identity-manager-spire",
				ParentIDTemplate: "spiffe://{{ .TrustDomain }}/spire/agent/k8s_psat/{{ .ClusterName }}/{{ .NodeMeta.UID }}",
				Reconcile: &spiffev1alpha.ReconcileConfig{
					ClusterSPIFFEIDs:             true,
					ClusterFederatedTrustDomains: true,
					ClusterStaticEntries:         true,
				},
			},
			ValidatingWebhookConfigurationName: "spire-controller-manager-webhook",
			SPIREServerSocketPath:              "/tmp/spire-server/private/api.sock",
			IgnoreNamespaces: []string{
				"kube-system",
				"kube-public",
				"local-path-storage",
				"openshift-*",
			},
			GCInterval: defaultControllerManagerGCInterval,
		},
	}
	if tlsCfg := pkgtls.GetTLSConfigForSCM(tlsProfileSpec); tlsCfg != nil {
		cmConfig.TLSConfig = tlsCfg
	}
	return cmConfig, nil
}

func generateSpireControllerManagerConfigYaml(config *v1alpha1.SpireServerSpec, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, tlsProfileSpec *configv1.TLSProfileSpec) (string, error) {
	controllerManagerConfig, err := generateControllerManagerConfig(config, ztwim, tlsProfileSpec)
	if err != nil {
		return "", err
	}
	configData, err := yaml.Marshal(controllerManagerConfig)
	if err != nil {
		return "", err
	}
	return string(configData), nil
}

func generateControllerManagerConfigMap(configYAML string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "spire-controller-manager",
			Namespace: utils.GetOperatorNamespace(),
			Labels:    utils.SpireControllerManagerLabels(nil),
		},
		Data: map[string]string{
			utils.SpireControllerManagerConfigKey: configYAML,
		},
	}
}

func generateSpireBundleConfigMap(config *v1alpha1.SpireServerSpec, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager) (*corev1.ConfigMap, error) {
	if ztwim.Spec.BundleConfigMap == "" {
		return nil, errors.New("bundle ConfigMap is empty")
	}
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ztwim.Spec.BundleConfigMap,
			Namespace: utils.GetOperatorNamespace(),
			Labels:    utils.SpireServerLabels(config.Labels),
		},
	}, nil
}
func GenerateSpireServerStatefulSet(config *v1alpha1.SpireServerSpec,
	spireServerConfigMapHash string,
	SpireControllerManagerConfigMapHash string) *appsv1.StatefulSet {

	// Generate standardized labels once and reuse them
	labels := utils.SpireServerLabels(config.Labels)

	// For selectors, we need only the core identifying labels (without custom user labels)
	selectorLabels := map[string]string{
		"app.kubernetes.io/name":      labels["app.kubernetes.io/name"],
		"app.kubernetes.io/instance":  labels["app.kubernetes.io/instance"],
		"app.kubernetes.io/component": labels["app.kubernetes.io/component"],
	}

	// Persistence is required, so we can directly access its fields.
	// Fields have defaults: Size="1Gi", AccessMode="ReadWriteOnce", StorageClass=""
	volumeResourceRequest := config.Persistence.Size
	volumeAccessMode := corev1.PersistentVolumeAccessMode(config.Persistence.AccessMode)

	var storageClassName *string
	if config.Persistence.StorageClass != "" {
		storageClassName = ptr.To(config.Persistence.StorageClass)
	}

	// Build base volume mounts for spire-server container
	spireServerVolumeMounts := []corev1.VolumeMount{
		{Name: "spire-server-socket", MountPath: "/tmp/spire-server/private"},
		{Name: "spire-config", MountPath: "/run/spire/config", ReadOnly: true},
		{Name: "spire-data", MountPath: "/run/spire/data"},
		{Name: "server-tmp", MountPath: "/tmp"},
	}

	// Build base volumes
	volumes := []corev1.Volume{
		{Name: "server-tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: "spire-config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "spire-server"}}}},
		{Name: "spire-server-socket", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: "spire-controller-manager-tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: "controller-manager-config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "spire-controller-manager"}}}},
	}

	// Add database TLS Secret volume and mount if configured
	if config.Datastore.TLSSecretName != "" {
		// Add volume mount for the TLS secret at fixed path
		spireServerVolumeMounts = append(spireServerVolumeMounts, corev1.VolumeMount{
			Name:      "db-certs",
			MountPath: DBTLSMountPath,
		})

		// Add volume for the TLS secret
		volumes = append(volumes, corev1.Volume{
			Name: "db-certs",
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{
					SecretName: config.Datastore.TLSSecretName,
				},
			},
		})
	}
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "spire-server",
			Namespace: utils.GetOperatorNamespace(),
			Labels:    labels,
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas:    ptr.To(int32(1)),
			ServiceName: "spire-server",
			Selector: &metav1.LabelSelector{
				MatchLabels: selectorLabels,
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{
						securityv1.RequiredSCCAnnotation:                                    utils.RestrictedV2SCCName,
						"kubectl.kubernetes.io/default-container":                           "spire-server",
						spireServerStatefulSetSpireServerConfigHashAnnotationKey:            spireServerConfigMapHash,
						spireServerStatefulSetSpireControllerManagerConfigHashAnnotationKey: SpireControllerManagerConfigMapHash,
					},
					Labels: labels,
				},
				Spec: corev1.PodSpec{
					ServiceAccountName: "spire-server",
					Containers: []corev1.Container{
						{
							SecurityContext: &corev1.SecurityContext{
								ReadOnlyRootFilesystem: ptr.To(true),
							},
							Name:            "spire-server",
							Image:           utils.GetSpireServerImage(),
							ImagePullPolicy: corev1.PullIfNotPresent,
							Args:            []string{"-expandEnv", "-config", "/run/spire/config/server.conf"},
							Env: []corev1.EnvVar{
								{Name: "PATH", Value: "/opt/spire/bin:/bin"},
							},
							Ports: []corev1.ContainerPort{
								{Name: "grpc", ContainerPort: 8081, Protocol: corev1.ProtocolTCP},
								{Name: spireServerHealthPort, ContainerPort: 8080, Protocol: corev1.ProtocolTCP},
							},
							LivenessProbe: &corev1.Probe{
								ProbeHandler:        corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/live", Port: intstr.FromString(spireServerHealthPort)}},
								InitialDelaySeconds: 15,
								PeriodSeconds:       60,
								TimeoutSeconds:      3,
								FailureThreshold:    2,
							},
							ReadinessProbe: &corev1.Probe{
								ProbeHandler:        corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/ready", Port: intstr.FromString(spireServerHealthPort)}},
								InitialDelaySeconds: 5,
								PeriodSeconds:       5,
							},
							Resources:    utils.DerefResourceRequirements(config.Resources),
							VolumeMounts: spireServerVolumeMounts,
						},
						{
							SecurityContext: &corev1.SecurityContext{
								ReadOnlyRootFilesystem: ptr.To(true),
							},
							Name:            "spire-controller-manager",
							Image:           utils.GetSpireControllerManagerImage(),
							ImagePullPolicy: corev1.PullIfNotPresent,
							Args:            []string{"--config=controller-manager-config.yaml"},
							Env: []corev1.EnvVar{
								{Name: "ENABLE_WEBHOOKS", Value: "true"},
							},
							Ports: []corev1.ContainerPort{
								{Name: "https", ContainerPort: 9443},
								{Name: spireCtrlMgrHealthPort, ContainerPort: 8083},
							},
							LivenessProbe: &corev1.Probe{
								ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/healthz", Port: intstr.FromString(spireCtrlMgrHealthPort)}},
							},
							ReadinessProbe: &corev1.Probe{
								ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/readyz", Port: intstr.FromString(spireCtrlMgrHealthPort)}},
							},
							VolumeMounts: []corev1.VolumeMount{
								{Name: "spire-server-socket", MountPath: "/tmp/spire-server/private", ReadOnly: true},
								{Name: "controller-manager-config", MountPath: "/controller-manager-config.yaml", SubPath: "controller-manager-config.yaml", ReadOnly: true},
								{Name: "spire-controller-manager-tmp", MountPath: "/tmp", SubPath: "spire-controller-manager"},
							},
							Resources: utils.DerefResourceRequirements(config.Resources),
						},
					},
					Volumes:      volumes,
					Affinity:     config.Affinity,
					NodeSelector: utils.DerefNodeSelector(config.NodeSelector),
					Tolerations:  utils.DerefTolerations(config.Tolerations),
				},
			},
			VolumeClaimTemplates: []corev1.PersistentVolumeClaim{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "spire-data"},
					Spec: corev1.PersistentVolumeClaimSpec{
						AccessModes:      []corev1.PersistentVolumeAccessMode{volumeAccessMode},
						StorageClassName: storageClassName,
						Resources: corev1.VolumeResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceStorage: resource.MustParse(volumeResourceRequest),
							},
						},
					},
				},
			},
		},
	}

	// Add proxy configuration if enabled
	utils.AddProxyConfigToPod(&sts.Spec.Template.Spec)

	// Add federation configuration if present
	if config.Federation != nil {
		addFederationConfigurationToStatefulSet(sts, config.Federation)
	}

	if config.UpstreamAuthority != nil {
		addUpstreamAuthorityToStatefulSet(sts, config.UpstreamAuthority)
	}

	return sts
}

func addUpstreamAuthorityToStatefulSet(sts *appsv1.StatefulSet, ua *v1alpha1.UpstreamAuthorityConfig) {
	if ua.Vault == nil {
		return
	}

	v := ua.Vault

	if v.K8sAuth != nil {
		audience := v.K8sAuth.Audience
		if audience == "" {
			audience = vaultTokenFileName
		}
		expirationSeconds := int64(600)

		sts.Spec.Template.Spec.Volumes = append(sts.Spec.Template.Spec.Volumes,
			corev1.Volume{
				Name: "vault-token",
				VolumeSource: corev1.VolumeSource{
					Projected: &corev1.ProjectedVolumeSource{
						Sources: []corev1.VolumeProjection{
							{
								ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
									Audience:          audience,
									ExpirationSeconds: &expirationSeconds,
									Path:              vaultTokenFileName,
								},
							},
						},
					},
				},
			},
		)

		sts.Spec.Template.Spec.Containers[0].VolumeMounts = append(
			sts.Spec.Template.Spec.Containers[0].VolumeMounts,
			corev1.VolumeMount{
				Name:      "vault-token",
				MountPath: vaultTokenMountDir,
				ReadOnly:  true,
			},
		)
	}

	if v.CACertSecretRef != nil {
		sts.Spec.Template.Spec.Volumes = append(sts.Spec.Template.Spec.Volumes,
			corev1.Volume{
				Name: "upstream-ca",
				VolumeSource: corev1.VolumeSource{
					Secret: &corev1.SecretVolumeSource{
						SecretName: v.CACertSecretRef.Name,
						Items: []corev1.KeyToPath{
							{
								Key:  v.CACertSecretRef.Key,
								Path: upstreamCACertFileName,
							},
						},
					},
				},
			},
		)

		sts.Spec.Template.Spec.Containers[0].VolumeMounts = append(
			sts.Spec.Template.Spec.Containers[0].VolumeMounts,
			corev1.VolumeMount{
				Name:      "upstream-ca",
				MountPath: upstreamCAMountPath,
				ReadOnly:  true,
			},
		)
	}
}

// addFederationConfigurationToStatefulSet adds federation port, volume and mount to the StatefulSet
func addFederationConfigurationToStatefulSet(sts *appsv1.StatefulSet, federation *v1alpha1.FederationConfig) {
	// Add federation port to spire-server container (first container)
	sts.Spec.Template.Spec.Containers[0].Ports = append(
		sts.Spec.Template.Spec.Containers[0].Ports,
		corev1.ContainerPort{Name: "federation", ContainerPort: 8443, Protocol: corev1.ProtocolTCP},
	)

	// Only add spire-server-tls volume if ServingCert is configured
	if federation.BundleEndpoint.HttpsWeb != nil && federation.BundleEndpoint.HttpsWeb.ServingCert != nil {
		// Always use service CA certificate for internal communication
		secretName := utils.SpireServerServingCertName

		// Add volume mount to spire-server container (first container)
		sts.Spec.Template.Spec.Containers[0].VolumeMounts = append(
			sts.Spec.Template.Spec.Containers[0].VolumeMounts,
			corev1.VolumeMount{
				Name:      "spire-server-tls",
				MountPath: "/run/spire/server-tls",
				ReadOnly:  true,
			},
		)

		// Add volume to pod spec with unified name
		sts.Spec.Template.Spec.Volumes = append(
			sts.Spec.Template.Spec.Volumes,
			corev1.Volume{
				Name: "spire-server-tls",
				VolumeSource: corev1.VolumeSource{
					Secret: &corev1.SecretVolumeSource{
						SecretName: secretName,
					},
				},
			},
		)
	}
}
func generateFederationRoute(server *v1alpha1.SpireServer, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager) *routev1.Route {
	labels := utils.SpireServerLabels(server.Spec.Labels)

	// Construct federation host using trust domain
	federationHost := "federation." + ztwim.Spec.TrustDomain

	route := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "spire-server-federation",
			Namespace: utils.OperatorNamespace,
			Labels:    labels,
		},
		Spec: routev1.RouteSpec{
			Host: federationHost,
			To: routev1.RouteTargetReference{
				Kind:   "Service",
				Name:   "spire-server",
				Weight: ptr.To(int32(100)),
			},
			Port: &routev1.RoutePort{
				TargetPort: intstr.FromString("federation"),
			},
			WildcardPolicy: routev1.WildcardPolicyNone,
		},
	}

	// Configure TLS based on profile
	switch server.Spec.Federation.BundleEndpoint.Profile {
	case v1alpha1.HttpsSpiffeProfile:
		// https_spiffe profile uses passthrough TLS
		route.Spec.TLS = &routev1.TLSConfig{
			Termination:                   routev1.TLSTerminationPassthrough,
			InsecureEdgeTerminationPolicy: routev1.InsecureEdgeTerminationPolicyRedirect,
		}
	case v1alpha1.HttpsWebProfile:
		// https_web profile: termination depends on ACME vs ServingCert
		if server.Spec.Federation.BundleEndpoint.HttpsWeb != nil &&
			server.Spec.Federation.BundleEndpoint.HttpsWeb.Acme != nil {
			// ACME: certificate is managed by SPIRE server, use passthrough
			// so clients see the ACME-issued cert directly
			route.Spec.TLS = &routev1.TLSConfig{
				Termination:                   routev1.TLSTerminationPassthrough,
				InsecureEdgeTerminationPolicy: routev1.InsecureEdgeTerminationPolicyRedirect,
			}
		} else {
			// ServingCert: use re-encrypt TLS
			route.Spec.TLS = &routev1.TLSConfig{
				Termination:                   routev1.TLSTerminationReencrypt,
				InsecureEdgeTerminationPolicy: routev1.InsecureEdgeTerminationPolicyRedirect,
			}

			// Set external certificate if provided
			if server.Spec.Federation.BundleEndpoint.HttpsWeb != nil &&
				server.Spec.Federation.BundleEndpoint.HttpsWeb.ServingCert != nil &&
				server.Spec.Federation.BundleEndpoint.HttpsWeb.ServingCert.ExternalSecretRef != "" {
				route.Spec.TLS.ExternalCertificate = &routev1.LocalObjectReference{
					Name: server.Spec.Federation.BundleEndpoint.HttpsWeb.ServingCert.ExternalSecretRef,
				}
			}
		}
	}

	return route
}
func checkFederationRouteConflict(current, desired *routev1.Route) bool {
	return !equality.Semantic.DeepEqual(current.Spec, desired.Spec) || !equality.Semantic.DeepEqual(current.Labels, desired.Labels)
}

var spireServerBaselineNetworkPolicyAssets = []string{
	utils.SpireServerNetworkPolicyIngressAssetName,
	utils.SpireServerNetworkPolicyEgressAllowAllAssetName,
}

var spireServerFederationNetworkPolicyAssets = []string{
	utils.SpireServerNetworkPolicyFederationIngressAssetName,
}

func networkPolicyFromAsset(assetName string, customLabels map[string]string) *networkingv1.NetworkPolicy {
	np := utils.DecodeNetworkPolicyObjBytes(assets.MustAsset(assetName))
	np.Namespace = utils.GetOperatorNamespace()
	labels := utils.SpireServerLabels(customLabels)
	for k, v := range labels {
		np.Labels[k] = v
	}
	return np
}

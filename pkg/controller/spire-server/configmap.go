package spire_server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/yaml"

	configv1 "github.com/openshift/api/config/v1"
	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/status"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
	pkgtls "github.com/openshift/zero-trust-workload-identity-manager/pkg/tls"
	spiffev1alpha "github.com/spiffe/spire-controller-manager/api/v1alpha1"
)

const (
	defaultCaKeyType = "rsa-2048"

	// Upstream Authority plugin names
	pluginNameUpstreamAuthority = "UpstreamAuthority"
	pluginNameCertManager       = "cert-manager"
	pluginNameVault             = "vault"
	pluginNameSpire             = "spire"
	upstreamAgentName           = "spire-agent-upstream"
	upstreamAgentConfigKey      = "agent.conf"
	upstreamAgentConfigDir      = "/run/spire/upstream/config"
	upstreamAgentSocketDir      = "/run/spire/upstream/sockets"
	upstreamAgentSocketPath     = upstreamAgentSocketDir + "/api.sock"
	upstreamAgentDataDir        = "/run/spire/upstream/data"
	upstreamAgentBundleDir      = "/run/spire/upstream/bundle"
	upstreamAgentBundleKey      = "bundle.crt"
	upstreamAgentTokenDir       = "/var/run/secrets/tokens"
	upstreamAgentTokenName      = "spire-agent"
	upstreamAgentHealthPort     = 8082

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

type ControllerManagerConfigYAML struct {
	Kind                                  string            `json:"kind"`
	APIVersion                            string            `json:"apiVersion"`
	Metadata                              metav1.ObjectMeta `json:"metadata"`
	spiffev1alpha.ControllerManagerConfig `json:",inline"`
	TLSConfig                             map[string]interface{} `json:"tlsConfig,omitempty"`
}

// reconcileSpireServerConfigMap reconciles the Spire Server ConfigMap
func (r *SpireServerReconciler) reconcileSpireServerConfigMap(ctx context.Context, server *v1alpha1.SpireServer, statusMgr *status.Manager, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, tlsProfileSpec *configv1.TLSProfileSpec, createOnlyMode bool) (string, error) {
	spireServerConfigMap, err := generateSpireServerConfigMap(&server.Spec, ztwim, tlsProfileSpec)
	if err != nil {
		r.log.Error(err, "failed to generate spire server config map")
		statusMgr.AddCondition(ServerConfigMapAvailable, "SpireServerConfigMapGenerationFailed",
			err.Error(),
			metav1.ConditionFalse)
		return "", err
	}

	if err = controllerutil.SetControllerReference(server, spireServerConfigMap, r.scheme); err != nil {
		r.log.Error(err, "failed to set controller reference")
		statusMgr.AddCondition(ServerConfigMapAvailable, "SpireServerConfigMapGenerationFailed",
			err.Error(),
			metav1.ConditionFalse)
		return "", err
	}

	var existingSpireServerCM corev1.ConfigMap
	err = r.ctrlClient.Get(ctx, types.NamespacedName{Name: spireServerConfigMap.Name, Namespace: spireServerConfigMap.Namespace}, &existingSpireServerCM)
	if err != nil && kerrors.IsNotFound(err) {
		if err = r.ctrlClient.Create(ctx, spireServerConfigMap); err != nil {
			if conflictErr := utils.HandleCreateConflict(err, spireServerConfigMap, r.log, statusMgr, ServerConfigMapAvailable); conflictErr != nil {
				return "", conflictErr
			}
			statusMgr.AddCondition(ServerConfigMapAvailable, "SpireServerConfigMapGenerationFailed",
				err.Error(),
				metav1.ConditionFalse)
			return "", fmt.Errorf("failed to create ConfigMap: %w", err)
		}
		r.log.Info("Created spire server ConfigMap")
	} else if err == nil {
		if existingSpireServerCM.Data[utils.SpireServerConfigKey] != spireServerConfigMap.Data[utils.SpireServerConfigKey] ||
			!equality.Semantic.DeepEqual(existingSpireServerCM.Labels, spireServerConfigMap.Labels) {
			if createOnlyMode {
				r.log.Info("Skipping ConfigMap update due to create-only mode")
			} else {
				spireServerConfigMap.ResourceVersion = existingSpireServerCM.ResourceVersion
				if err = r.ctrlClient.Update(ctx, spireServerConfigMap); err != nil {
					statusMgr.AddCondition(ServerConfigMapAvailable, "SpireServerConfigMapGenerationFailed",
						err.Error(),
						metav1.ConditionFalse)
					return "", fmt.Errorf("failed to update ConfigMap: %w", err)
				}
				r.log.Info("Updated ConfigMap with new config")
			}
		}
	} else {
		statusMgr.AddCondition(ServerConfigMapAvailable, "SpireServerConfigMapGenerationFailed",
			err.Error(),
			metav1.ConditionFalse)
		return "", err
	}

	statusMgr.AddCondition(ServerConfigMapAvailable, "SpireConfigMapResourceCreated",
		"SpireServer config map resources applied",
		metav1.ConditionTrue)

	// Generate config hash
	spireServerConfJSON, err := marshalToJSON(generateServerConfMap(&server.Spec, ztwim, tlsProfileSpec))
	if err != nil {
		r.log.Error(err, "failed to marshal spire server config map to JSON")
		return "", err
	}

	return generateConfigHash(spireServerConfJSON), nil
}

// reconcileSpireControllerManagerConfigMap reconciles the Spire Controller Manager ConfigMap
func (r *SpireServerReconciler) reconcileSpireControllerManagerConfigMap(ctx context.Context, server *v1alpha1.SpireServer, statusMgr *status.Manager, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, tlsProfileSpec *configv1.TLSProfileSpec, createOnlyMode bool) (string, error) {
	spireControllerManagerConfig, err := generateSpireControllerManagerConfigYaml(&server.Spec, ztwim, tlsProfileSpec)
	if err != nil {
		r.log.Error(err, "Failed to generate spire controller manager config")
		statusMgr.AddCondition(ControllerManagerConfigAvailable, "SpireControllerManagerConfigMapGenerationFailed",
			err.Error(),
			metav1.ConditionFalse)
		return "", err
	}

	spireControllerManagerConfigMap := generateControllerManagerConfigMap(spireControllerManagerConfig)
	if err = controllerutil.SetControllerReference(server, spireControllerManagerConfigMap, r.scheme); err != nil {
		r.log.Error(err, "failed to set controller reference on spire controller manager config")
		statusMgr.AddCondition(ControllerManagerConfigAvailable, "SpireControllerManagerConfigMapGenerationFailed",
			err.Error(),
			metav1.ConditionFalse)
		return "", err
	}

	var existingSpireControllerManagerCM corev1.ConfigMap
	err = r.ctrlClient.Get(ctx, types.NamespacedName{Name: spireControllerManagerConfigMap.Name, Namespace: spireControllerManagerConfigMap.Namespace}, &existingSpireControllerManagerCM)
	if err != nil && kerrors.IsNotFound(err) {
		if err = r.ctrlClient.Create(ctx, spireControllerManagerConfigMap); err != nil {
			if conflictErr := utils.HandleCreateConflict(err, spireControllerManagerConfigMap, r.log, statusMgr, ControllerManagerConfigAvailable); conflictErr != nil {
				return "", conflictErr
			}
			r.log.Error(err, "failed to create spire controller manager config map")
			statusMgr.AddCondition(ControllerManagerConfigAvailable, "SpireControllerManagerConfigMapGenerationFailed",
				err.Error(),
				metav1.ConditionFalse)
			return "", fmt.Errorf("failed to create ConfigMap: %w", err)
		}
		r.log.Info("Created spire controller manager ConfigMap")
	} else if err == nil {
		if existingSpireControllerManagerCM.Data[utils.SpireControllerManagerConfigKey] != spireControllerManagerConfigMap.Data[utils.SpireControllerManagerConfigKey] ||
			!equality.Semantic.DeepEqual(existingSpireControllerManagerCM.Labels, spireControllerManagerConfigMap.Labels) {
			if createOnlyMode {
				r.log.Info("Skipping spire controller manager ConfigMap update due to create-only mode")
			} else {
				spireControllerManagerConfigMap.ResourceVersion = existingSpireControllerManagerCM.ResourceVersion
				if err = r.ctrlClient.Update(ctx, spireControllerManagerConfigMap); err != nil {
					statusMgr.AddCondition(ControllerManagerConfigAvailable, "SpireControllerManagerConfigMapGenerationFailed",
						err.Error(),
						metav1.ConditionFalse)
					return "", fmt.Errorf("failed to update ConfigMap: %w", err)
				}
				r.log.Info("Updated ConfigMap with new config")
			}
		}
	} else {
		r.log.Error(err, "failed to get spire controller manager config map")
		statusMgr.AddCondition(ControllerManagerConfigAvailable, "SpireControllerManagerConfigMapGetFailed",
			err.Error(),
			metav1.ConditionFalse)
		return "", err
	}

	statusMgr.AddCondition(ControllerManagerConfigAvailable, "SpireControllerManagerConfigMapCreated",
		"spire controller manager config map resources applied",
		metav1.ConditionTrue)

	return generateConfigHashFromString(spireControllerManagerConfig), nil
}

// reconcileSpireBundleConfigMap reconciles the Spire Bundle ConfigMap
func (r *SpireServerReconciler) reconcileSpireBundleConfigMap(ctx context.Context, server *v1alpha1.SpireServer, statusMgr *status.Manager, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager) error {
	spireBundleCM, err := generateSpireBundleConfigMap(&server.Spec, ztwim)
	if err != nil {
		r.log.Error(err, "failed to generate spire bundle config map")
		statusMgr.AddCondition(BundleConfigAvailable, "SpireBundleConfigMapGenerationFailed",
			err.Error(),
			metav1.ConditionFalse)
		return err
	}

	if err := controllerutil.SetControllerReference(server, spireBundleCM, r.scheme); err != nil {
		r.log.Error(err, "failed to set controller reference on spire bundle config")
		statusMgr.AddCondition(BundleConfigAvailable, "SpireBundleConfigMapGenerationFailed",
			err.Error(),
			metav1.ConditionFalse)
		return err
	}

	err = r.ctrlClient.Create(ctx, spireBundleCM)
	if err != nil && !kerrors.IsAlreadyExists(err) {
		r.log.Error(err, "failed to create spire bundle config map")
		statusMgr.AddCondition(BundleConfigAvailable, "SpireBundleConfigMapGenerationFailed",
			err.Error(),
			metav1.ConditionFalse)
		return fmt.Errorf("failed to create spire-bundle ConfigMap: %w", err)
	}

	statusMgr.AddCondition(BundleConfigAvailable, "SpireBundleConfigMapCreated",
		"spire bundle config map resources applied",
		metav1.ConditionTrue)
	return nil
}

// generateSpireServerConfigMap generates the spire-server ConfigMap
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
							"clusters": buildAttestorClusters(config, ztwim),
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

// buildAttestorClusters builds the k8s_psat plugin's cluster list. The first entry
// is always the local cluster (for spire-agent attestation). Downstream entries are
// appended for each cluster in externalK8sPSAT.clusters, each pointing to the
// mounted kubeconfig for TokenReview calls against that cluster's API server.
func buildAttestorClusters(config *v1alpha1.SpireServerSpec, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager) []map[string]interface{} {
	downstream := sortedDownstreamClusters(config)
	clusters := make([]map[string]interface{}, 0, 1+len(downstream))
	clusters = append(clusters, map[string]interface{}{ztwim.Spec.ClusterName: map[string]interface{}{
		"allowed_node_label_keys":    []string{},
		"allowed_pod_label_keys":     []string{},
		"audience":                   []string{"spire-server"},
		"service_account_allow_list": []string{fmt.Sprintf("%s:spire-agent", utils.GetOperatorNamespace())},
	}})
	for _, cluster := range downstream {
		clusters = append(clusters, map[string]interface{}{cluster.Name: map[string]interface{}{
			"kube_config_file":           downstreamKubeConfigDirectory(cluster) + "/" + downstreamKubeConfigKey,
			"audience":                   []string{"spire-server"},
			"service_account_allow_list": []string{fmt.Sprintf("%s:spire-server", utils.GetOperatorNamespace())},
		}})
	}
	return clusters
}

func buildUpstreamAuthorityPlugin(ua *v1alpha1.UpstreamAuthorityConfig) []map[string]interface{} {
	if ua.Spire != nil {
		return []map[string]interface{}{{pluginNameSpire: map[string]interface{}{
			"plugin_data": map[string]interface{}{
				"server_address":      ua.Spire.ServerAddress,
				"server_port":         upstreamServerPort(ua.Spire),
				"workload_api_socket": upstreamAgentSocketPath,
			},
		}}}
	}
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

func upstreamServerPort(config *v1alpha1.UpstreamAuthoritySpire) int32 {
	if config.ServerPort == 0 {
		return 443
	}
	return config.ServerPort
}

func hasSpireUpstream(server *v1alpha1.SpireServer) bool {
	return server.Spec.UpstreamAuthority != nil && server.Spec.UpstreamAuthority.Spire != nil
}

func generateUpstreamAgentConfigMap(server *v1alpha1.SpireServer, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager) (*corev1.ConfigMap, error) {
	upstream := server.Spec.UpstreamAuthority.Spire
	config := map[string]interface{}{
		"agent": map[string]interface{}{
			"data_dir":          upstreamAgentDataDir,
			"log_level":         utils.GetLogLevelFromString(server.Spec.LogLevel),
			"log_format":        utils.GetLogFormatFromString(server.Spec.LogFormat),
			"server_address":    upstream.ServerAddress,
			"server_port":       upstreamServerPort(upstream),
			"socket_path":       upstreamAgentSocketPath,
			"trust_bundle_path": upstreamAgentBundleDir + "/" + upstreamAgentBundleKey,
			"trust_domain":      ztwim.Spec.TrustDomain,
			"rebootstrap_mode":  "auto",
		},
		"plugins": map[string]interface{}{
			"KeyManager": []map[string]interface{}{{"disk": map[string]interface{}{
				"plugin_data": map[string]interface{}{"directory": upstreamAgentDataDir},
			}}},
			"NodeAttestor": []map[string]interface{}{{"k8s_psat": map[string]interface{}{
				"plugin_data": map[string]interface{}{"cluster": ztwim.Spec.ClusterName, "token_path": upstreamAgentTokenDir + "/" + upstreamAgentTokenName},
			}}},
			"WorkloadAttestor": []map[string]interface{}{{"unix": map[string]interface{}{
				"plugin_data": map[string]interface{}{"discover_workload_path": true},
			}}},
		},
		"health_checks": map[string]interface{}{
			"bind_address": "0.0.0.0", "bind_port": upstreamAgentHealthPort,
			"listener_enabled": true, "live_path": "/live", "ready_path": "/ready",
		},
	}
	data, err := marshalToJSON(config)
	if err != nil {
		return nil, err
	}
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: upstreamAgentName, Namespace: utils.GetOperatorNamespace(), Labels: utils.SpireServerLabels(server.Spec.Labels)},
		Data:       map[string]string{upstreamAgentConfigKey: string(data)},
	}, nil
}

// reconcileUpstreamAgentConfigMap uses a fresh version on every retry and never
// adopts a colliding ConfigMap belonging to an administrator or another owner.
func (r *SpireServerReconciler) reconcileUpstreamAgentConfigMap(ctx context.Context, server *v1alpha1.SpireServer, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, createOnly bool) (string, error) {
	if !hasSpireUpstream(server) {
		return "", nil
	}
	desired, err := generateUpstreamAgentConfigMap(server, ztwim)
	if err != nil {
		return "", err
	}
	if err := controllerutil.SetControllerReference(server, desired, r.scheme); err != nil {
		return "", err
	}
	hash := generateConfigHashFromString(desired.Data[upstreamAgentConfigKey])
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var existing corev1.ConfigMap
		err := r.ctrlClient.Get(ctx, types.NamespacedName{Name: desired.Name, Namespace: desired.Namespace}, &existing)
		if kerrors.IsNotFound(err) {
			return r.ctrlClient.Create(ctx, desired)
		}
		if err != nil {
			return err
		}
		if !metav1.IsControlledBy(&existing, server) {
			return fmt.Errorf("ConfigMap %s/%s is not owned by SpireServer", existing.Namespace, existing.Name)
		}
		if createOnly {
			hash = generateConfigHashFromString(existing.Data[upstreamAgentConfigKey])
			return nil
		}
		if equality.Semantic.DeepEqual(existing.Data, desired.Data) && equality.Semantic.DeepEqual(existing.Labels, desired.Labels) {
			return nil
		}
		existing.Data = desired.Data
		existing.Labels = desired.Labels
		return r.ctrlClient.Update(ctx, &existing)
	})
	if err != nil {
		return "", fmt.Errorf("reconcile upstream agent ConfigMap: %w", err)
	}
	return hash, nil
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

func (r *SpireServerReconciler) cleanupUpstreamAgentConfigMap(ctx context.Context, server *v1alpha1.SpireServer, createOnly bool) error {
	if createOnly {
		return nil
	}
	var cm corev1.ConfigMap
	if err := r.ctrlClient.Get(ctx, types.NamespacedName{Name: upstreamAgentName, Namespace: utils.GetOperatorNamespace()}, &cm); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(&cm, server) {
		return nil
	}
	// Both preconditions protect against replacing the object or changing its
	// ownership between the read and delete. Conflicts retry via Reconcile.
	return client.IgnoreNotFound(r.ctrlClient.Delete(ctx, &cm, client.Preconditions{UID: &cm.UID, ResourceVersion: &cm.ResourceVersion}))
}

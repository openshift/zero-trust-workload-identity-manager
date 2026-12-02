package spire_agent

import (
	"encoding/json"
	"fmt"
	"path"

	configv1 "github.com/openshift/api/config/v1"
	securityv1 "github.com/openshift/api/security/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/operator/assets"
	pkgtls "github.com/openshift/zero-trust-workload-identity-manager/pkg/tls"
)

// getSpireAgentServiceAccount returns the Spire Agent ServiceAccount with proper labels
func getSpireAgentServiceAccount(customLabels map[string]string) *corev1.ServiceAccount {
	sa := utils.DecodeServiceAccountObjBytes(assets.MustAsset(utils.SpireAgentServiceAccountAssetName))
	sa.Labels = utils.SpireAgentLabels(customLabels)
	sa.Namespace = utils.GetOperatorNamespace()
	return sa
}

func getSpireAgentService(customLabels map[string]string) *corev1.Service {
	svc := utils.DecodeServiceObjBytes(assets.MustAsset(utils.SpireAgentServiceAssetName))
	svc.Labels = utils.SpireAgentLabels(customLabels)
	svc.Namespace = utils.GetOperatorNamespace()
	svc.Spec.Selector = map[string]string{
		"app.kubernetes.io/name":     "spire-agent",
		"app.kubernetes.io/instance": utils.StandardInstance,
	}
	return svc
}

func getSpireAgentClusterRole(customLabels map[string]string) *rbacv1.ClusterRole {
	cr := utils.DecodeClusterRoleObjBytes(assets.MustAsset(utils.SpireAgentClusterRoleAssetName))
	cr.Labels = utils.SpireAgentLabels(customLabels)
	return cr
}

func getSpireAgentClusterRoleBinding(customLabels map[string]string) *rbacv1.ClusterRoleBinding {
	crb := utils.DecodeClusterRoleBindingObjBytes(assets.MustAsset(utils.SpireAgentClusterRoleBindingAssetName))
	crb.Labels = utils.SpireAgentLabels(customLabels)
	// Update the subject namespace
	for i := range crb.Subjects {
		crb.Subjects[i].Namespace = utils.GetOperatorNamespace()
	}
	return crb
}

func generateSpireAgentSCC(config *v1alpha1.SpireAgent) *securityv1.SecurityContextConstraints {
	return &securityv1.SecurityContextConstraints{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "spire-agent",
			Labels: utils.SpireAgentLabels(config.Spec.Labels),
		},
		ReadOnlyRootFilesystem: true,
		RunAsUser: securityv1.RunAsUserStrategyOptions{
			Type: securityv1.RunAsUserStrategyRunAsAny,
		},
		SELinuxContext: securityv1.SELinuxContextStrategyOptions{
			Type: securityv1.SELinuxStrategyMustRunAs,
		},
		SupplementalGroups: securityv1.SupplementalGroupsStrategyOptions{
			Type: securityv1.SupplementalGroupsStrategyMustRunAs,
		},
		FSGroup: securityv1.FSGroupStrategyOptions{
			Type: securityv1.FSGroupStrategyMustRunAs,
		},
		Users: []string{
			fmt.Sprintf("system:serviceaccount:%s:spire-agent", utils.GetOperatorNamespace()),
		},
		Volumes: []securityv1.FSType{
			securityv1.FSTypeConfigMap,
			securityv1.FSTypeHostPath,
			securityv1.FSProjected,
			securityv1.FSTypeSecret,
			securityv1.FSTypeEmptyDir,
		},
		AllowHostDirVolumePlugin: true,
		AllowHostIPC:             false,
		AllowHostNetwork:         false,
		AllowHostPID:             true,
		AllowHostPorts:           false,
		AllowPrivilegeEscalation: ptr.To(false),
		AllowPrivilegedContainer: false,
		AllowedCapabilities:      []corev1.Capability{},
		DefaultAddCapabilities:   []corev1.Capability{},
		RequiredDropCapabilities: []corev1.Capability{
			"ALL",
		},
		Groups: []string{},
	}
}

func generateAgentConfig(cfg *v1alpha1.SpireAgent, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, tlsProfileSpec *configv1.TLSProfileSpec) map[string]interface{} {
	spireServerAddress := "spire-server." + utils.GetOperatorNamespace()
	agentConf := map[string]interface{}{
		"agent": map[string]interface{}{
			"data_dir":          "/var/lib/spire",
			"log_level":         utils.GetLogLevelFromString(cfg.Spec.LogLevel),
			"log_format":        utils.GetLogFormatFromString(cfg.Spec.LogFormat),
			"rebootstrap_mode":  "auto",
			"server_address":    spireServerAddress,
			"server_port":       "443",
			"socket_path":       "/tmp/spire-agent/public/spire-agent.sock",
			"trust_bundle_path": "/run/spire/bundle/bundle.crt",
			"trust_domain":      ztwim.Spec.TrustDomain,
			// SDS settings required for Envoy/Istio integration.
			// default_bundle_name "null" prevents the local-only handler intercepting "ROOTCA".
			// default_all_bundles_name "ROOTCA" routes Envoy's "ROOTCA" request to buildAll(),
			// serving both local and federated CA bundles. Safe for single-cluster too —
			// buildAll() returns only the local CA when no federated bundles exist.
			"sds": map[string]interface{}{
				"default_bundle_name":      "null",
				"default_all_bundles_name": "ROOTCA",
			},
		},
		"health_checks": map[string]interface{}{
			"bind_address":     "0.0.0.0",
			"bind_port":        9982,
			"listener_enabled": true,
			"live_path":        "/live",
			"ready_path":       "/ready",
		},
		"plugins": map[string]interface{}{
			"KeyManager": []map[string]interface{}{
				{"memory": map[string]interface{}{"plugin_data": nil}},
			},
		},
		"telemetry": map[string]interface{}{
			"Prometheus": map[string]interface{}{
				"host": "0.0.0.0",
				"port": "9402",
			},
		},
	}

	if cfg.Spec.NodeAttestor != nil && cfg.Spec.NodeAttestor.K8sPSATEnabled == "true" {
		agentConf["plugins"].(map[string]interface{})["NodeAttestor"] = []map[string]interface{}{
			{
				"k8s_psat": map[string]interface{}{
					"plugin_data": map[string]interface{}{
						"cluster": ztwim.Spec.ClusterName,
					},
				},
			},
		}
	}

	if cfg.Spec.WorkloadAttestors != nil && cfg.Spec.WorkloadAttestors.K8sEnabled == "true" {
		plugin := map[string]interface{}{
			"disable_container_selectors":    utils.StringToBool(cfg.Spec.WorkloadAttestors.DisableContainerSelectors),
			"node_name_env":                  "MY_NODE_NAME",
			"use_new_container_locator":      utils.StringToBool(cfg.Spec.WorkloadAttestors.UseNewContainerLocator),
			"verbose_container_locator_logs": false,
		}

		// Configure kubelet verification based on WorkloadAttestorsVerification settings
		configureKubeletVerification(plugin, cfg.Spec.WorkloadAttestors.WorkloadAttestorsVerification)

		agentConf["plugins"].(map[string]interface{})["WorkloadAttestor"] = []map[string]interface{}{
			{"k8s": map[string]interface{}{"plugin_data": plugin}},
		}
	}

	if tlsCfg := pkgtls.GetTLSConfigForSpiffeSpire(tlsProfileSpec); tlsCfg != nil {
		agentConf["agent"].(map[string]interface{})[utils.TLSConfigKey] = tlsCfg
	}

	return agentConf
}

// configureKubeletVerification configures the kubelet TLS verification settings
// based on the WorkloadAttestorsVerification configuration.
// This maps to SPIRE's skip_kubelet_verification and kubelet_ca_path options.
func configureKubeletVerification(plugin map[string]interface{}, verification *v1alpha1.WorkloadAttestorsVerification) {
	// Default to skip if no verification config is provided
	if verification == nil || verification.Type == "" || verification.Type == utils.WorkloadAttestorVerificationTypeSkip {
		plugin["skip_kubelet_verification"] = true
		return
	}

	switch verification.Type {
	case utils.WorkloadAttestorVerificationTypeHostCert:
		// hostCert: hostCertPath is required by CEL validation
		plugin["skip_kubelet_verification"] = false
		plugin["kubelet_ca_path"] = buildHostCertPath(verification)

	case utils.WorkloadAttestorVerificationTypeAuto:
		// auto: if hostCertPath is specified use it, otherwise use OpenShift defaults
		plugin["skip_kubelet_verification"] = false
		if hostCertPath := buildHostCertPath(verification); hostCertPath != "" {
			plugin["kubelet_ca_path"] = hostCertPath
		} else {
			plugin["kubelet_ca_path"] = path.Join(utils.DefaultKubeletCABasePath, utils.DefaultKubeletCAFileName)
		}

	default:
		// Unknown type, default to skip
		plugin["skip_kubelet_verification"] = true
	}
}

// buildHostCertPath constructs the full path to the kubelet CA certificate.
// Returns empty string if either hostCertBasePath or hostCertFileName is not specified.
func buildHostCertPath(verification *v1alpha1.WorkloadAttestorsVerification) string {
	if verification == nil {
		return ""
	}

	// Both basePath and fileName are required
	if verification.HostCertBasePath == "" || verification.HostCertFileName == "" {
		return ""
	}

	return path.Join(verification.HostCertBasePath, verification.HostCertFileName)
}

func generateSpireAgentConfigMap(spireAgentConfig *v1alpha1.SpireAgent, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, tlsProfileSpec *configv1.TLSProfileSpec) (*corev1.ConfigMap, string, error) {
	agentConfig := generateAgentConfig(spireAgentConfig, ztwim, tlsProfileSpec)
	agentConfigJSON, err := json.MarshalIndent(agentConfig, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("failed to marshal agent config: %w", err)
	}

	spireAgentConfigHash := utils.GenerateConfigHash(agentConfigJSON)

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "spire-agent",
			Namespace: utils.GetOperatorNamespace(),
			Labels:    utils.SpireAgentLabels(spireAgentConfig.Spec.Labels),
			Annotations: map[string]string{
				utils.AppManagedByLabelKey: utils.AppManagedByLabelValue,
			},
		},
		Data: map[string]string{
			utils.SpireAgentConfigKey: string(agentConfigJSON),
		},
	}

	return cm, spireAgentConfigHash, nil
}

func generateSpireAgentDaemonSet(config v1alpha1.SpireAgentSpec, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, spireAgentConfigHash string) *appsv1.DaemonSet {

	// Generate standardized labels once and reuse them
	labels := utils.SpireAgentLabels(config.Labels)

	// For selectors, we need only the core identifying labels (without custom user labels)
	selectorLabels := map[string]string{
		"app.kubernetes.io/name":      labels["app.kubernetes.io/name"],
		"app.kubernetes.io/instance":  labels["app.kubernetes.io/instance"],
		"app.kubernetes.io/component": labels["app.kubernetes.io/component"],
	}

	volumeMounts := []corev1.VolumeMount{
		{Name: "spire-config", MountPath: "/opt/spire/conf/agent", ReadOnly: true},
		{Name: "spire-agent-persistence", MountPath: "/var/lib/spire"},
		{Name: "spire-bundle", MountPath: "/run/spire/bundle", ReadOnly: true},
		{Name: "spire-agent-socket-dir", MountPath: "/tmp/spire-agent/public"},
		{Name: "spire-token", MountPath: "/var/run/secrets/tokens"},
	}

	volumes := []corev1.Volume{
		{
			Name: "spire-config",
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "spire-agent"}},
			},
		},
		{Name: "spire-agent-admin-socket-dir", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: "spire-agent-persistence", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{
			Name: "spire-bundle",
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: ztwim.Spec.BundleConfigMap}},
			},
		},
		{
			Name: "spire-token",
			VolumeSource: corev1.VolumeSource{
				Projected: &corev1.ProjectedVolumeSource{
					Sources: []corev1.VolumeProjection{
						{
							ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
								Path:              "spire-agent",
								ExpirationSeconds: ptr.To(int64(7200)),
								Audience:          "spire-server",
							},
						},
					},
				},
			},
		},
		{
			Name: "spire-agent-socket-dir",
			VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{
					Path: config.SocketPath,
					Type: hostPathTypePtr(corev1.HostPathDirectoryOrCreate),
				},
			},
		},
	}

	// Conditionally add kubelet CA hostPath mount for hostCert verification mode
	if hostCertPath := getHostCertMountPath(config.WorkloadAttestors); hostCertPath != "" {
		volumes = append(volumes, corev1.Volume{
			Name: "kubelet-ca",
			VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{
					Path: hostCertPath,
					Type: hostPathTypePtr(corev1.HostPathDirectory),
				},
			},
		})
		volumeMounts = append(volumeMounts, corev1.VolumeMount{
			Name:      "kubelet-ca",
			MountPath: hostCertPath,
			ReadOnly:  true,
		})
	}

	ds := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "spire-agent",
			Namespace: utils.GetOperatorNamespace(),
			Labels:    labels,
		},
		Spec: appsv1.DaemonSetSpec{
			Selector: &metav1.LabelSelector{
				MatchLabels: selectorLabels,
			},
			UpdateStrategy: appsv1.DaemonSetUpdateStrategy{
				Type: appsv1.RollingUpdateDaemonSetStrategyType,
				RollingUpdate: &appsv1.RollingUpdateDaemonSet{
					MaxUnavailable: &intstr.IntOrString{IntVal: 1},
				},
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{
						"kubectl.kubernetes.io/default-container":            "spire-agent",
						spireAgentDaemonSetSpireAgentConfigHashAnnotationKey: spireAgentConfigHash,
					},
					Labels: labels,
				},
				Spec: corev1.PodSpec{
					HostPID:            true,
					HostNetwork:        false,
					DNSPolicy:          corev1.DNSClusterFirst,
					ServiceAccountName: "spire-agent",
					Containers: []corev1.Container{
						{
							Name:            "spire-agent",
							Image:           utils.GetSpireAgentImage(),
							ImagePullPolicy: corev1.PullIfNotPresent,
							Args:            []string{"-config", "/opt/spire/conf/agent/agent.conf"},
							Env: []corev1.EnvVar{
								{Name: "PATH", Value: "/opt/spire/bin:/bin"},
								{
									Name: "MY_NODE_NAME",
									ValueFrom: &corev1.EnvVarSource{
										FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
									},
								},
							},
							Ports: []corev1.ContainerPort{
								{Name: "healthz", ContainerPort: 9982},
							},
							LivenessProbe: &corev1.Probe{
								InitialDelaySeconds: 15,
								PeriodSeconds:       60,
								ProbeHandler: corev1.ProbeHandler{
									HTTPGet: &corev1.HTTPGetAction{
										Path: "/live",
										Port: intstr.FromString("healthz"),
									},
								},
							},
							ReadinessProbe: &corev1.Probe{
								InitialDelaySeconds: 10,
								PeriodSeconds:       30,
								ProbeHandler: corev1.ProbeHandler{
									HTTPGet: &corev1.HTTPGetAction{
										Path: "/ready",
										Port: intstr.FromString("healthz"),
									},
								},
							},
							VolumeMounts: volumeMounts,
							Resources:    utils.DerefResourceRequirements(config.Resources),
							SecurityContext: &corev1.SecurityContext{
								AllowPrivilegeEscalation: ptr.To(false),
								Privileged:               ptr.To(false),
								Capabilities: &corev1.Capabilities{
									Drop: []corev1.Capability{
										"ALL",
									},
								},
								ReadOnlyRootFilesystem: ptr.To(true),
							},
						},
					},
					Affinity:     config.Affinity,
					NodeSelector: utils.DerefNodeSelector(config.NodeSelector),
					Tolerations:  utils.DerefTolerations(config.Tolerations),
					Volumes:      volumes,
				},
			},
		},
	}

	// Add proxy configuration with internal services added to NO_PROXY.
	// spire-agent primarily communicates with internal services (spire-server, K8s API),
	// but may need proxy for external access in some configurations (e.g., cloud attestation).
	// The internal service names are added to NO_PROXY to ensure internal traffic bypasses the proxy.
	utils.AddProxyConfigToPodWithInternalNoProxy(&ds.Spec.Template.Spec)

	return ds
}

// getHostCertMountPath returns the host path to mount for kubelet CA verification.
// Returns empty string if no host mount is needed (skip mode).
// For auto mode without explicit paths, returns the OpenShift default path.
func getHostCertMountPath(workloadAttestors *v1alpha1.WorkloadAttestors) string {
	if workloadAttestors == nil || workloadAttestors.WorkloadAttestorsVerification == nil {
		return ""
	}

	verification := workloadAttestors.WorkloadAttestorsVerification

	switch verification.Type {
	case utils.WorkloadAttestorVerificationTypeHostCert:
		// hostCert: paths are required by CEL validation
		return verification.HostCertBasePath

	case utils.WorkloadAttestorVerificationTypeAuto:
		// auto: use specified path or fall back to OpenShift defaults
		if verification.HostCertBasePath != "" && verification.HostCertFileName != "" {
			return verification.HostCertBasePath
		}
		// Use OpenShift default path for seamless operation
		return utils.DefaultKubeletCABasePath

	default:
		// skip or unknown - no host mount needed
		return ""
	}
}

func hostPathTypePtr(t corev1.HostPathType) *corev1.HostPathType {
	return &t
}

var spireAgentBaselineNetworkPolicyAssets = []string{
	utils.SpireAgentNetworkPolicyIngressAssetName,
	utils.SpireAgentNetworkPolicyEgressAllowAllAssetName,
}

func networkPolicyFromAsset(assetName string, customLabels map[string]string) *networkingv1.NetworkPolicy {
	np := utils.DecodeNetworkPolicyObjBytes(assets.MustAsset(assetName))
	np.Namespace = utils.GetOperatorNamespace()
	labels := utils.SpireAgentLabels(customLabels)
	for k, v := range labels {
		np.Labels[k] = v
	}
	return np
}

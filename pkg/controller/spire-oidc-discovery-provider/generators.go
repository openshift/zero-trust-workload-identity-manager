package spire_oidc_discovery_provider

import (
	"encoding/json"
	"errors"
	"fmt"

	configv1 "github.com/openshift/api/config/v1"
	routev1 "github.com/openshift/api/route/v1"
	securityv1 "github.com/openshift/api/security/v1"
	spiffev1alpha1 "github.com/spiffe/spire-controller-manager/api/v1alpha1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/operator/assets"
	pkgtls "github.com/openshift/zero-trust-workload-identity-manager/pkg/tls"
)

// getSpireOIDCDiscoveryProviderServiceAccount returns the OIDC discovery provider SA
func getSpireOIDCDiscoveryProviderServiceAccount(customLabels map[string]string) *corev1.ServiceAccount {
	sa := utils.DecodeServiceAccountObjBytes(assets.MustAsset(utils.SpireOIDCDiscoveryProviderServiceAccountAssetName))
	sa.Labels = utils.SpireOIDCDiscoveryProviderLabels(customLabels)
	sa.Namespace = utils.GetOperatorNamespace()
	return sa
}
func getSpireOIDCDiscoveryProviderService(customLabels map[string]string) *corev1.Service {
	svc := utils.DecodeServiceObjBytes(assets.MustAsset(utils.SpireOIDCDiscoveryProviderServiceAssetName))
	svc.Labels = utils.SpireOIDCDiscoveryProviderLabels(customLabels)
	svc.Namespace = utils.GetOperatorNamespace()
	svc.Spec.Selector = map[string]string{
		"app.kubernetes.io/name":     "spiffe-oidc-discovery-provider",
		"app.kubernetes.io/instance": utils.StandardInstance,
	}
	return svc
}
func generateSpireIODCDiscoveryProviderSpiffeID(customLabels map[string]string) *spiffev1alpha1.ClusterSPIFFEID {
	clusterSpiffeID := &spiffev1alpha1.ClusterSPIFFEID{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "zero-trust-workload-identity-manager-spire-oidc-discovery-provider",
			Labels: utils.SpireOIDCDiscoveryProviderLabels(customLabels),
		},
		Spec: spiffev1alpha1.ClusterSPIFFEIDSpec{
			ClassName:        "zero-trust-workload-identity-manager-spire",
			Hint:             "oidc-discovery-provider",
			SPIFFEIDTemplate: "spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}",
			DNSNameTemplates: []string{
				"oidc-discovery.{{ .TrustDomain }}",
			},
			AutoPopulateDNSNames: true,
			PodSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{
					"app.kubernetes.io/name":      "spiffe-oidc-discovery-provider",
					"app.kubernetes.io/instance":  "cluster-zero-trust-workload-identity-manager",
					"app.kubernetes.io/component": "discovery",
				},
			},
			NamespaceSelector: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{
						Key:      "kubernetes.io/metadata.name",
						Operator: metav1.LabelSelectorOpIn,
						Values: []string{
							utils.GetOperatorNamespace(),
						},
					},
				},
			},
		},
	}
	return clusterSpiffeID
}

func generateDefaultFallbackClusterSPIFFEID(customLabels map[string]string) *spiffev1alpha1.ClusterSPIFFEID {
	clusterSpiffeID := &spiffev1alpha1.ClusterSPIFFEID{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "zero-trust-workload-identity-manager-spire-default",
			Labels: utils.SpireOIDCDiscoveryProviderLabels(customLabels),
		},
		Spec: spiffev1alpha1.ClusterSPIFFEIDSpec{
			ClassName:        "zero-trust-workload-identity-manager-spire",
			Hint:             "default",
			SPIFFEIDTemplate: "spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}",
			Fallback:         true,
			NamespaceSelector: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{
						Key:      "kubernetes.io/metadata.name",
						Operator: metav1.LabelSelectorOpNotIn,
						Values: []string{
							utils.GetOperatorNamespace(),
						},
					},
				},
			},
		},
	}
	return clusterSpiffeID
}
func generateOIDCConfigMapFromCR(dp *v1alpha1.SpireOIDCDiscoveryProvider, ztwim *v1alpha1.ZeroTrustWorkloadIdentityManager, tlsProfileSpec *configv1.TLSProfileSpec) (*corev1.ConfigMap, error) {
	if dp == nil {
		return nil, errors.New("spire OIDC Discovery Provider Config is nil")
	}

	// Socket filename is hardcoded to match SPIRE Agent configuration
	// The SPIRE Agent creates the socket with filename "spire-agent.sock" (hardcoded in agent config)
	const agentSocketName = "spire-agent.sock"

	// Determine trust domain
	trustDomain := ztwim.Spec.TrustDomain

	// JWT Issuer validation and normalization
	jwtIssuer, err := utils.StripProtocolFromJWTIssuer(dp.Spec.JwtIssuer)
	if err != nil {
		return nil, fmt.Errorf("invalid JWT issuer URL: %w", err)
	}
	// OIDC config map data
	oidcDefaultDomain := "spire-spiffe-oidc-discovery-provider." + utils.GetOperatorNamespace()
	oidcSVCDomain := "spire-spiffe-oidc-discovery-provider." + utils.GetOperatorNamespace() + ".svc.cluster.local"
	oidcConfig := map[string]interface{}{
		"domains": []string{
			"spire-spiffe-oidc-discovery-provider",
			oidcDefaultDomain,
			oidcSVCDomain,
			jwtIssuer,
		},
		"health_checks": map[string]string{
			"bind_port":  "8008",
			"live_path":  "/live",
			"ready_path": "/ready",
		},
		"log_level":  utils.GetLogLevelFromString(dp.Spec.LogLevel),
		"log_format": utils.GetLogFormatFromString(dp.Spec.LogFormat),
		"serving_cert_file": map[string]string{
			"addr":           ":8443",
			"cert_file_path": "/etc/oidc/tls/tls.crt",
			"key_file_path":  "/etc/oidc/tls/tls.key",
		},
		"workload_api": map[string]string{
			"socket_path":  "/spiffe-workload-api/" + agentSocketName,
			"trust_domain": trustDomain,
		},
	}

	if tlsCfg := pkgtls.GetTLSConfigForSpiffeSpire(tlsProfileSpec); tlsCfg != nil {
		oidcConfig[utils.TLSConfigKey] = tlsCfg
	}

	oidcJSON, err := json.MarshalIndent(oidcConfig, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal OIDC config: %w", err)
	}

	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "spire-spiffe-oidc-discovery-provider",
			Namespace: utils.GetOperatorNamespace(),
			Labels:    utils.SpireOIDCDiscoveryProviderLabels(dp.Spec.Labels),
		},
		Data: map[string]string{
			"oidc-discovery-provider.conf": string(oidcJSON),
		},
	}

	return configMap, nil
}
func generateDeployment(config *v1alpha1.SpireOIDCDiscoveryProvider, spireOidcConfigMapHash string) *appsv1.Deployment {

	// Generate standardized labels once and reuse them
	labels := utils.SpireOIDCDiscoveryProviderLabels(config.Spec.Labels)

	// For selectors, we need only the core identifying labels (without custom user labels)
	selectorLabels := map[string]string{
		"app.kubernetes.io/name":      labels["app.kubernetes.io/name"],
		"app.kubernetes.io/instance":  labels["app.kubernetes.io/instance"],
		"app.kubernetes.io/component": labels["app.kubernetes.io/component"],
	}

	replicas := int32(1)
	if config.Spec.ReplicaCount > 0 {
		replicas = int32(config.Spec.ReplicaCount)
	}

	// Apply default CSI driver name if not specified
	csiDriverName := config.Spec.CSIDriverName
	if csiDriverName == "" {
		csiDriverName = "csi.spiffe.io"
	}

	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "spire-spiffe-oidc-discovery-provider",
			Namespace: utils.GetOperatorNamespace(),
			Labels:    labels,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{
				MatchLabels: selectorLabels,
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labels,
					Annotations: map[string]string{
						securityv1.RequiredSCCAnnotation:                    utils.RestrictedV2SCCName,
						spireOidcDeploymentSpireOidcConfigHashAnnotationKey: spireOidcConfigMapHash,
					},
				},
				Spec: corev1.PodSpec{
					ServiceAccountName: "spire-spiffe-oidc-discovery-provider",
					Volumes: []corev1.Volume{
						{
							Name: "spiffe-workload-api",
							VolumeSource: corev1.VolumeSource{
								CSI: &corev1.CSIVolumeSource{
									Driver:   csiDriverName,
									ReadOnly: ptr.To(true),
								},
							},
						},
						{
							Name:         "spire-oidc-sockets",
							VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
						},
						{
							Name: "spire-oidc-config",
							VolumeSource: corev1.VolumeSource{
								ConfigMap: &corev1.ConfigMapVolumeSource{
									LocalObjectReference: corev1.LocalObjectReference{
										Name: "spire-spiffe-oidc-discovery-provider",
									},
								},
							},
						},
						{
							Name: "tls-certs",
							VolumeSource: corev1.VolumeSource{
								Secret: &corev1.SecretVolumeSource{
									SecretName: "oidc-serving-cert",
								},
							},
						},
					},
					Containers: []corev1.Container{
						{
							SecurityContext: &corev1.SecurityContext{
								ReadOnlyRootFilesystem: ptr.To(true),
							},
							Name:            "spiffe-oidc-discovery-provider",
							Image:           utils.GetSpireOIDCDiscoveryProviderImage(),
							ImagePullPolicy: corev1.PullIfNotPresent,
							Args:            []string{"-config", "/run/spire/oidc/config/oidc-discovery-provider.conf"},
							Ports: []corev1.ContainerPort{
								{Name: "healthz", ContainerPort: 8008, Protocol: corev1.ProtocolTCP},
								{Name: "https", ContainerPort: 8443, Protocol: corev1.ProtocolTCP},
							},
							VolumeMounts: []corev1.VolumeMount{
								{Name: "spiffe-workload-api", MountPath: "/spiffe-workload-api", ReadOnly: true},
								{Name: "spire-oidc-sockets", MountPath: "/run/spire/oidc-sockets", ReadOnly: false},
								{Name: "spire-oidc-config", MountPath: "/run/spire/oidc/config/oidc-discovery-provider.conf", SubPath: "oidc-discovery-provider.conf", ReadOnly: true},
								{Name: "tls-certs", MountPath: "/etc/oidc/tls", ReadOnly: true},
							},
							ReadinessProbe: &corev1.Probe{
								ProbeHandler: corev1.ProbeHandler{
									HTTPGet: &corev1.HTTPGetAction{
										Path:   "/ready",
										Port:   intstr.FromString("healthz"),
										Scheme: corev1.URISchemeHTTP,
									},
								},
								InitialDelaySeconds: 5,
								PeriodSeconds:       5,
							},
							LivenessProbe: &corev1.Probe{
								ProbeHandler: corev1.ProbeHandler{
									HTTPGet: &corev1.HTTPGetAction{
										Path:   "/live",
										Port:   intstr.FromString("healthz"),
										Scheme: corev1.URISchemeHTTP,
									},
								},
								InitialDelaySeconds: 5,
								PeriodSeconds:       5,
							},
							Resources: utils.DerefResourceRequirements(config.Spec.Resources),
						},
					},
					Affinity:     config.Spec.Affinity,
					NodeSelector: utils.DerefNodeSelector(config.Spec.NodeSelector),
					Tolerations:  utils.DerefTolerations(config.Spec.Tolerations),
				},
			},
		},
	}

	// Add proxy configuration if enabled
	utils.AddProxyConfigToPod(&deployment.Spec.Template.Spec)

	return deployment
}
func getExternalCertRole(customLabels map[string]string) *rbacv1.Role {
	role := utils.DecodeRoleObjBytes(assets.MustAsset(utils.SpireOIDCExternalCertRoleAssetName))
	role.Labels = utils.SpireOIDCDiscoveryProviderLabels(customLabels)
	role.Namespace = utils.GetOperatorNamespace()
	return role
}

func getExternalCertRoleBinding(customLabels map[string]string) *rbacv1.RoleBinding {
	rb := utils.DecodeRoleBindingObjBytes(assets.MustAsset(utils.SpireOIDCExternalCertRoleBindingAssetName))
	rb.Labels = utils.SpireOIDCDiscoveryProviderLabels(customLabels)
	rb.Namespace = utils.GetOperatorNamespace()
	// Note: subjects namespace (openshift-ingress) is already set in the template
	return rb
}
func checkRouteConflict(current, desired *routev1.Route) bool {
	return !equality.Semantic.DeepEqual(current.Spec, desired.Spec) || !equality.Semantic.DeepEqual(current.Labels, desired.Labels)
}

// generateOIDCDiscoveryProviderRoute creates an OpenShift Route resource for the SPIRE OIDC Discovery Provider
func generateOIDCDiscoveryProviderRoute(config *v1alpha1.SpireOIDCDiscoveryProvider) (*routev1.Route, error) {
	labels := utils.SpireOIDCDiscoveryProviderLabels(config.Spec.Labels)

	// JWT Issuer validation and normalization
	jwtIssuer, err := utils.StripProtocolFromJWTIssuer(config.Spec.JwtIssuer)
	if err != nil {
		return nil, fmt.Errorf("invalid JWT issuer URL: %w", err)
	}

	route := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "spire-oidc-discovery-provider",
			Namespace: utils.GetOperatorNamespace(),
			Labels:    labels,
		},
		Spec: routev1.RouteSpec{
			Host: jwtIssuer,
			Port: &routev1.RoutePort{
				TargetPort: intstr.FromString("https"),
			},
			TLS: &routev1.TLSConfig{
				Termination:                   routev1.TLSTerminationReencrypt,
				InsecureEdgeTerminationPolicy: routev1.InsecureEdgeTerminationPolicyRedirect,
			},
			To: routev1.RouteTargetReference{
				Kind:   "Service",
				Name:   "spire-spiffe-oidc-discovery-provider",
				Weight: &[]int32{100}[0], // Pointer to 100
			},
			WildcardPolicy: routev1.WildcardPolicyNone,
		},
	}

	if config.Spec.ExternalSecretRef != "" {
		route.Spec.TLS.ExternalCertificate = &routev1.LocalObjectReference{
			Name: config.Spec.ExternalSecretRef,
		}
	}

	return route, nil
}

var spireOIDCBaselineNetworkPolicyAssets = []string{
	utils.SpireOIDCDiscoveryProviderNetworkPolicyIngressAssetName,
}

func networkPolicyFromAsset(assetName string, customLabels map[string]string) *networkingv1.NetworkPolicy {
	np := utils.DecodeNetworkPolicyObjBytes(assets.MustAsset(assetName))
	np.Namespace = utils.GetOperatorNamespace()
	labels := utils.SpireOIDCDiscoveryProviderLabels(customLabels)
	for k, v := range labels {
		np.Labels[k] = v
	}
	return np
}

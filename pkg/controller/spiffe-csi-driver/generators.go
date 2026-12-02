package spiffe_csi_driver

import (
	"fmt"

	securityv1 "github.com/openshift/api/security/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/operator/assets"
)

// getSpiffeCSIDriverServiceAccount returns the Spiffe CSI Driver ServiceAccount with proper labels
func getSpiffeCSIDriverServiceAccount(customLabels map[string]string) *corev1.ServiceAccount {
	sa := utils.DecodeServiceAccountObjBytes(assets.MustAsset(utils.SpiffeCsiDriverServiceAccountAssetName))
	sa.Labels = utils.SpiffeCSIDriverLabels(customLabels)
	sa.Namespace = utils.GetOperatorNamespace()
	return sa
}

// getSpiffeCSIDriver returns the Spiffe CSI Driver with proper labels and configurable plugin name
func getSpiffeCSIDriver(pluginName string, customLabels map[string]string) *storagev1.CSIDriver {
	csiDriver := utils.DecodeCsiDriverObjBytes(assets.MustAsset(utils.SpiffeCsiDriverAssetName))

	// Set the configurable plugin name
	csiDriver.Name = pluginName

	// Set labels
	csiDriver.Labels = utils.SpiffeCSIDriverLabels(customLabels)
	csiDriver.Labels["security.openshift.io/csi-ephemeral-volume-profile"] = "restricted"
	return csiDriver
}

const (
	privilegedSCCClusterRoleName = "system:openshift:scc:privileged"
	privilegedSCCRoleBindingName = "spire-csi-use-privileged-scc"
)

func getSpiffeCSIDriverPrivilegedRoleBinding(customLabels map[string]string) *rbacv1.RoleBinding {
	rb := utils.DecodeRoleBindingObjBytes(assets.MustAsset(utils.SpiffeCsiDriverPrivilegedRoleBindingAssetName))
	rb.Labels = utils.SpiffeCSIDriverLabels(customLabels)
	rb.Namespace = utils.GetOperatorNamespace()
	rb.Name = privilegedSCCRoleBindingName
	rb.Subjects[0].Namespace = utils.GetOperatorNamespace()
	rb.RoleRef.Name = privilegedSCCClusterRoleName
	return rb
}

// needsUpdate returns true if DaemonSet needs to be updated.
func needsUpdate(current, desired appsv1.DaemonSet) bool {
	return utils.ResourceNeedsUpdate(&current, &desired)
}

func generateSpiffeCsiDriverDaemonSet(config v1alpha1.SpiffeCSIDriverSpec) *appsv1.DaemonSet {

	// Generate standardized labels once and reuse them
	labels := utils.SpiffeCSIDriverLabels(config.Labels)

	// For selectors, we need only the core identifying labels (without custom user labels)
	selectorLabels := map[string]string{
		"app.kubernetes.io/name":      labels["app.kubernetes.io/name"],
		"app.kubernetes.io/instance":  labels["app.kubernetes.io/instance"],
		"app.kubernetes.io/component": labels["app.kubernetes.io/component"],
	}

	ds := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "spire-spiffe-csi-driver",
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
					MaxUnavailable: &intstr.IntOrString{
						Type:   intstr.Int,
						IntVal: 1,
					},
				},
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{
						securityv1.RequiredSCCAnnotation: utils.PrivilegedSCCName,
					},
					Labels: labels,
				},
				Spec: corev1.PodSpec{
					ServiceAccountName: "spire-spiffe-csi-driver",
					Affinity:           config.Affinity,
					Tolerations:        utils.DerefTolerations(config.Tolerations),
					NodeSelector:       utils.DerefNodeSelector(config.NodeSelector),
					InitContainers: []corev1.Container{
						{
							Name:  "set-context",
							Image: utils.GetSpiffeCsiInitContainerImage(),
							Command: []string{
								"chcon", "-Rvt", "container_file_t", "spire-agent-socket/",
							},
							ImagePullPolicy: corev1.PullAlways,
							SecurityContext: &corev1.SecurityContext{
								Privileged: ptr.To(true),
								Capabilities: &corev1.Capabilities{
									Drop: []corev1.Capability{"all"},
								},
							},
							VolumeMounts: []corev1.VolumeMount{
								{
									Name:      "spire-agent-socket-dir",
									MountPath: "/spire-agent-socket",
								},
							},
							TerminationMessagePath:   "/dev/termination-log",
							TerminationMessagePolicy: corev1.TerminationMessageReadFile,
						},
					},
					Containers: []corev1.Container{
						{
							Name:  "spiffe-csi-driver",
							Image: utils.GetSpiffeCSIDriverImage(),
							Args: []string{
								"-workload-api-socket-dir", "/spire-agent-socket",
								"-plugin-name", config.PluginName,
								"-csi-socket-path", "/spiffe-csi/csi.sock",
							},
							ImagePullPolicy: corev1.PullIfNotPresent,
							Env: []corev1.EnvVar{
								{
									Name: "MY_NODE_NAME",
									ValueFrom: &corev1.EnvVarSource{
										FieldRef: &corev1.ObjectFieldSelector{
											FieldPath: "spec.nodeName",
										},
									},
								},
							},
							SecurityContext: &corev1.SecurityContext{
								ReadOnlyRootFilesystem: ptr.To(true),
								Privileged:             ptr.To(true),
								Capabilities: &corev1.Capabilities{
									Drop: []corev1.Capability{"all"},
								},
							},
							Resources: utils.DerefResourceRequirements(config.Resources),
							VolumeMounts: []corev1.VolumeMount{
								{
									Name:      "spire-agent-socket-dir",
									MountPath: "/spire-agent-socket",
									ReadOnly:  true,
								},
								{
									Name:      "spiffe-csi-socket-dir",
									MountPath: "/spiffe-csi",
								},
								{
									Name:             "mountpoint-dir",
									MountPath:        "/var/lib/kubelet/pods",
									MountPropagation: mountPropagationPtr(corev1.MountPropagationBidirectional),
								},
							},
						},
						{
							Name:  "node-driver-registrar",
							Image: utils.GetNodeDriverRegistrarImage(),
							Args: []string{
								"-csi-address", "/spiffe-csi/csi.sock",
								"-kubelet-registration-path", fmt.Sprintf("/var/lib/kubelet/plugins/%s/csi.sock", config.PluginName),
								"-health-port", "9809",
							},
							ImagePullPolicy: corev1.PullIfNotPresent,
							VolumeMounts: []corev1.VolumeMount{
								{
									Name:      "spiffe-csi-socket-dir",
									MountPath: "/spiffe-csi",
								},
								{
									Name:      "kubelet-plugin-registration-dir",
									MountPath: "/registration",
								},
							},
							Ports: []corev1.ContainerPort{
								{
									ContainerPort: 9809,
									Name:          "healthz",
								},
							},
							Resources: utils.DerefResourceRequirements(config.Resources),
							LivenessProbe: &corev1.Probe{
								InitialDelaySeconds: 5,
								TimeoutSeconds:      5,
								ProbeHandler: corev1.ProbeHandler{
									HTTPGet: &corev1.HTTPGetAction{
										Path: "/healthz",
										Port: intstr.FromString("healthz"),
									},
								},
							},
							SecurityContext: &corev1.SecurityContext{
								Privileged: ptr.To(true),
								Capabilities: &corev1.Capabilities{
									Drop: []corev1.Capability{"all"},
								},
							},
						},
					},
					Volumes: []corev1.Volume{
						{
							Name: "spire-agent-socket-dir",
							VolumeSource: corev1.VolumeSource{
								HostPath: &corev1.HostPathVolumeSource{
									Path: config.AgentSocketPath,
									Type: hostPathTypePtr(corev1.HostPathDirectoryOrCreate),
								},
							},
						},
						{
							Name: "spiffe-csi-socket-dir",
							VolumeSource: corev1.VolumeSource{
								HostPath: &corev1.HostPathVolumeSource{
									Path: fmt.Sprintf("/var/lib/kubelet/plugins/%s", config.PluginName),
									Type: hostPathTypePtr(corev1.HostPathDirectoryOrCreate),
								},
							},
						},
						{
							Name: "mountpoint-dir",
							VolumeSource: corev1.VolumeSource{
								HostPath: &corev1.HostPathVolumeSource{
									Path: "/var/lib/kubelet/pods",
									Type: hostPathTypePtr(corev1.HostPathDirectory),
								},
							},
						},
						{
							Name: "kubelet-plugin-registration-dir",
							VolumeSource: corev1.VolumeSource{
								HostPath: &corev1.HostPathVolumeSource{
									Path: "/var/lib/kubelet/plugins_registry",
									Type: hostPathTypePtr(corev1.HostPathDirectory),
								},
							},
						},
					},
				},
			},
		},
	}

	return ds
}

func hostPathTypePtr(t corev1.HostPathType) *corev1.HostPathType {
	return &t
}

func mountPropagationPtr(mp corev1.MountPropagationMode) *corev1.MountPropagationMode {
	return &mp
}

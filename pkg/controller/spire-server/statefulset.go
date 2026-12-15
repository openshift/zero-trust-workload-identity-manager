package spire_server

import (
	"context"
	"fmt"

	securityv1 "github.com/openshift/api/security/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"

	"k8s.io/utils/ptr"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/status"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
)

const (
	spireServerStatefulSetSpireServerConfigHashAnnotationKey            = "ztwim.openshift.io/spire-server-config-hash"
	spireServerStatefulSetSpireControllerManagerConfigHashAnnotationKey = "ztwim.openshift.io/spire-controller-manager-config-hash"
	spireServerHealthPort                                               = "server-healthz"
	spireCtrlMgrHealthPort                                              = "ctrlmgr-healthz"
	upstreamAgentConfigHashAnnotation                                   = "ztwim.openshift.io/upstream-agent-config-hash"
)

// reconcileStatefulSet reconciles the Spire Server StatefulSet
func (r *SpireServerReconciler) reconcileStatefulSet(ctx context.Context, server *v1alpha1.SpireServer, statusMgr *status.Manager, createOnlyMode bool, spireServerConfigMapHash, spireControllerManagerConfigMapHash, upstreamConfigHash string) error {
	sts := GenerateSpireServerStatefulSet(&server.Spec, spireServerConfigMapHash, spireControllerManagerConfigMapHash, upstreamConfigHash)
	if err := controllerutil.SetControllerReference(server, sts, r.scheme); err != nil {
		r.log.Error(err, "failed to set controller reference on spire server stateful set resource")
		statusMgr.AddCondition(StatefulSetAvailable, "SpireServerStatefulSetGenerationFailed",
			err.Error(),
			metav1.ConditionFalse)
		return err
	}

	var existingSTS appsv1.StatefulSet
	err := r.ctrlClient.Get(ctx, types.NamespacedName{Name: sts.Name, Namespace: sts.Namespace}, &existingSTS)
	if err != nil && kerrors.IsNotFound(err) {
		if err = r.ctrlClient.Create(ctx, sts); err != nil {
			if conflictErr := utils.HandleCreateConflict(err, sts, r.log, statusMgr, StatefulSetAvailable); conflictErr != nil {
				return conflictErr
			}
			statusMgr.AddCondition(StatefulSetAvailable, "SpireServerStatefulSetCreationFailed",
				err.Error(),
				metav1.ConditionFalse)
			return fmt.Errorf("failed to create StatefulSet: %w", err)
		}
		r.log.Info("Created spire server StatefulSet")
	} else if err == nil {
		if needsUpdate(existingSTS, *sts) {
			if createOnlyMode {
				r.log.Info("Skipping StatefulSet update due to create-only mode")
			} else {
				sts.ResourceVersion = existingSTS.ResourceVersion
				if err = r.ctrlClient.Update(ctx, sts); err != nil {
					statusMgr.AddCondition(StatefulSetAvailable, "SpireServerStatefulSetUpdateFailed",
						err.Error(),
						metav1.ConditionFalse)
					return fmt.Errorf("failed to update StatefulSet: %w", err)
				}
				r.log.Info("Updated spire server StatefulSet")
				// Update returns the applied generation; a cached health read may still
				// describe the previous template while the new spec is rolling out.
				if sts.Generation != existingSTS.Generation {
					statusMgr.AddCondition(StatefulSetAvailable, "StatefulSetNotReady",
						status.GetStatefulSetStatusMessage(sts), metav1.ConditionFalse)
					return nil
				}
			}
		}
	} else {
		r.log.Error(err, "failed to get spire server stateful set resource")
		statusMgr.AddCondition(StatefulSetAvailable, "SpireServerStatefulSetGetFailed",
			err.Error(),
			metav1.ConditionFalse)
		return err
	}

	// With the default OrderedReady pod management policy, the StatefulSet
	// controller will not replace a not-ready pod whose revision does not match
	// updateRevision. This occurs when a failed rollout is corrected (the config
	// hash reverts to a previous value or changes to a new value while the broken
	// pod blocks the OrderedReady gate). Delete the pod so the controller can
	// recreate it from the current template.
	// See: https://github.com/kubernetes/kubernetes/issues/67250
	// Do not delete existing pods in create-only mode.
	if !createOnlyMode &&
		// Wait until the StatefulSet controller has selected a desired revision.
		existingSTS.Status.UpdateRevision != "" &&
		// Wait until that controller has processed the current StatefulSet generation.
		existingSTS.Status.ObservedGeneration >= existingSTS.Generation {
		var pod corev1.Pod
		podErr := r.ctrlClient.Get(ctx, types.NamespacedName{
			Name: sts.Name + "-0", Namespace: sts.Namespace,
		}, &pod)
		if podErr != nil && !kerrors.IsNotFound(podErr) {
			statusMgr.AddCondition(StatefulSetAvailable, "SpireServerPodGetFailed",
				podErr.Error(), metav1.ConditionFalse)
			return fmt.Errorf("failed to get pod for stale-revision check: %w", podErr)
		}
		if podErr == nil {
			podRevision := pod.Labels[appsv1.ControllerRevisionHashLabelKey]
			// Only delete a pod controlled by this StatefulSet.
			if metav1.IsControlledBy(&pod, &existingSTS) &&
				// A pod without a revision label cannot be identified as stale.
				podRevision != "" &&
				// Pod was created from a revision that is not the desired state.
				podRevision != existingSTS.Status.UpdateRevision &&
				// Pod is not ready, so the OrderedReady gate blocks replacement.
				!isPodReady(&pod) &&
				// Pod is not already being deleted by another actor.
				pod.DeletionTimestamp == nil {
				r.log.Info("Deleting not-ready pod on stale revision",
					"pod", pod.Name,
					"podRevision", podRevision,
					"updateRevision", existingSTS.Status.UpdateRevision)
				// Do not delete a replacement pod or one that became ready after this read.
				options := client.Preconditions{UID: &pod.UID, ResourceVersion: &pod.ResourceVersion}
				if err := r.ctrlClient.Delete(ctx, &pod, options); err != nil && !kerrors.IsNotFound(err) {
					statusMgr.AddCondition(StatefulSetAvailable, "SpireServerPodRecoveryFailed",
						fmt.Sprintf("Failed to replace the unready SPIRE server pod running an outdated configuration: %v", err),
						metav1.ConditionFalse)
					return fmt.Errorf("failed to delete stale-revision pod: %w", err)
				}
				statusMgr.AddCondition(StatefulSetAvailable, "StatefulSetNotReady",
					"Replacing pod on stale revision", metav1.ConditionFalse)
				return nil
			}
		}
	}

	// Check StatefulSet health/readiness
	statusMgr.CheckStatefulSetHealth(ctx, sts.Name, sts.Namespace, StatefulSetAvailable)

	return nil
}

func isPodReady(pod *corev1.Pod) bool {
	if pod.Status.Phase != corev1.PodRunning {
		return false
	}
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

const (
	// DBTLSMountPath is the fixed mount path for database TLS certificates
	DBTLSMountPath = "/run/spire/db/certs"
)

func GenerateSpireServerStatefulSet(config *v1alpha1.SpireServerSpec,
	spireServerConfigMapHash string,
	SpireControllerManagerConfigMapHash, upstreamConfigHash string) *appsv1.StatefulSet {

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

	// Mount each downstream cluster's kubeconfig Secret so the SPIRE server can
	// call TokenReview on the downstream API server during k8s_psat attestation.
	// Kubelet propagates Secret updates to the mounted files automatically.
	for _, cluster := range sortedDownstreamClusters(config) {
		volumeName := downstreamVolumeName(cluster)
		volumes = append(volumes, corev1.Volume{
			Name: volumeName,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName: downstreamSecretName(cluster),
				Items:      []corev1.KeyToPath{{Key: downstreamKubeConfigKey, Path: downstreamKubeConfigKey}},
			}},
		})
		spireServerVolumeMounts = append(spireServerVolumeMounts, corev1.VolumeMount{
			Name: volumeName, MountPath: downstreamKubeConfigDirectory(cluster), ReadOnly: true,
		})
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
		if config.UpstreamAuthority.Spire != nil {
			// Config-hash only: trust-bundle Secret mounts are kubelet-synced and
			// the upstream agent rebootstrap_mode=auto picks up rotations in place.
			sts.Spec.Template.Annotations[upstreamAgentConfigHashAnnotation] = upstreamConfigHash
		}
	}

	return sts
}

func addUpstreamAuthorityToStatefulSet(sts *appsv1.StatefulSet, ua *v1alpha1.UpstreamAuthorityConfig) {
	if ua.Spire != nil {
		addUpstreamAgentToStatefulSet(sts, ua.Spire)
		return
	}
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

// All containers inherit the same namespace-allocated UID from restricted-v2.
// Unix path attestation requires that identity and the shared process namespace.
func addUpstreamAgentToStatefulSet(sts *appsv1.StatefulSet, upstream *v1alpha1.UpstreamAuthoritySpire) {
	pod := &sts.Spec.Template.Spec
	pod.ShareProcessNamespace = ptr.To(true)
	pod.Containers[0].VolumeMounts = append(pod.Containers[0].VolumeMounts,
		corev1.VolumeMount{Name: "upstream-socket", MountPath: upstreamAgentSocketDir, ReadOnly: true})
	pod.Volumes = append(pod.Volumes,
		corev1.Volume{Name: "upstream-socket", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		corev1.Volume{Name: "upstream-data", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		corev1.Volume{Name: "upstream-tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		corev1.Volume{Name: "upstream-config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: upstreamAgentName}}}},
		corev1.Volume{Name: "upstream-bundle", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: upstream.TrustBundleSecret, Items: []corev1.KeyToPath{{Key: upstreamAgentBundleKey, Path: upstreamAgentBundleKey}}}}},
		corev1.Volume{Name: "upstream-token", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Audience: "spire-server", ExpirationSeconds: ptr.To(int64(600)), Path: upstreamAgentTokenName}}}}}},
	)
	pod.Containers = append(pod.Containers, corev1.Container{
		Name: upstreamAgentName, Image: utils.GetSpireAgentImage(), ImagePullPolicy: corev1.PullIfNotPresent,
		Args: []string{"-config", upstreamAgentConfigDir + "/" + upstreamAgentConfigKey},
		SecurityContext: &corev1.SecurityContext{
			ReadOnlyRootFilesystem: ptr.To(true), AllowPrivilegeEscalation: ptr.To(false), RunAsNonRoot: ptr.To(true),
			Capabilities:   &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		Ports:          []corev1.ContainerPort{{Name: "upstream-health", ContainerPort: upstreamAgentHealthPort, Protocol: corev1.ProtocolTCP}},
		LivenessProbe:  &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/live", Port: intstr.FromInt32(upstreamAgentHealthPort), Scheme: corev1.URISchemeHTTP}}, InitialDelaySeconds: 15, PeriodSeconds: 60, TimeoutSeconds: 3, FailureThreshold: 2},
		ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/ready", Port: intstr.FromInt32(upstreamAgentHealthPort), Scheme: corev1.URISchemeHTTP}}, InitialDelaySeconds: 5, PeriodSeconds: 5},
		VolumeMounts: []corev1.VolumeMount{
			{Name: "upstream-socket", MountPath: upstreamAgentSocketDir},
			{Name: "upstream-data", MountPath: upstreamAgentDataDir},
			{Name: "upstream-tmp", MountPath: "/tmp"},
			{Name: "upstream-config", MountPath: upstreamAgentConfigDir, ReadOnly: true},
			{Name: "upstream-bundle", MountPath: upstreamAgentBundleDir, ReadOnly: true},
			{Name: "upstream-token", MountPath: upstreamAgentTokenDir, ReadOnly: true},
		},
	})
}

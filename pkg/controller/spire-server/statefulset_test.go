package spire_server

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/go-logr/logr"
	securityv1 "github.com/openshift/api/security/v1"
	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/client/fakes"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/status"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const testStatefulSetKind = "StatefulSet"

func TestGenerateSpireServerStatefulSet(t *testing.T) {
	// Setup test inputs with required Persistence field (now a value type, not pointer)
	config := &v1alpha1.SpireServerSpec{
		Persistence: v1alpha1.Persistence{
			Size:         "1Gi",
			AccessMode:   "ReadWriteOnce",
			StorageClass: "",
		},
		CommonConfig: v1alpha1.CommonConfig{
			Labels: map[string]string{
				"custom-label": "test-value",
			},
		},
	}
	serverConfigHash := "test-server-hash"
	controllerConfigHash := "test-controller-hash"

	// Call the function
	statefulSet := GenerateSpireServerStatefulSet(config, serverConfigHash, controllerConfigHash, "")

	// Test basic metadata
	t.Run("Validates StatefulSet metadata", func(t *testing.T) {
		if statefulSet.Name != "spire-server" {
			t.Errorf("Expected name 'spire-server', got %q", statefulSet.Name)
		}

		if statefulSet.Namespace != utils.GetOperatorNamespace() {
			t.Errorf("Expected namespace %q, got %q", utils.GetOperatorNamespace(), statefulSet.Namespace)
		}

		// Check standard labels
		customLabels := map[string]string{"custom-label": "test-value"}
		expectedLabels := utils.SpireServerLabels(customLabels)

		for k, v := range expectedLabels {
			if statefulSet.Labels[k] != v {
				t.Errorf("Expected label %q to be %q, got %q", k, v, statefulSet.Labels[k])
			}
		}
	})

	// Test StatefulSet spec
	t.Run("Validates StatefulSet spec", func(t *testing.T) {
		if *statefulSet.Spec.Replicas != 1 {
			t.Errorf("Expected 1 replica, got %d", *statefulSet.Spec.Replicas)
		}

		if statefulSet.Spec.ServiceName != "spire-server" {
			t.Errorf("Expected service name 'spire-server', got %q", statefulSet.Spec.ServiceName)
		}

		// Check if selector matches the pod template labels
		for k, v := range statefulSet.Spec.Selector.MatchLabels {
			if statefulSet.Spec.Template.Labels[k] != v {
				t.Errorf("Selector label %q=%q doesn't match pod template label %q", k, v, statefulSet.Spec.Template.Labels[k])
			}
		}
	})

	// Test Pod Template annotations
	t.Run("Validates Pod Template annotations", func(t *testing.T) {
		expectedAnnotations := map[string]string{
			securityv1.RequiredSCCAnnotation:                                    utils.RestrictedV2SCCName,
			"kubectl.kubernetes.io/default-container":                           "spire-server",
			spireServerStatefulSetSpireServerConfigHashAnnotationKey:            serverConfigHash,
			spireServerStatefulSetSpireControllerManagerConfigHashAnnotationKey: controllerConfigHash,
		}

		for k, v := range expectedAnnotations {
			if statefulSet.Spec.Template.Annotations[k] != v {
				t.Errorf("Expected annotation %q to be %q, got %q", k, v, statefulSet.Spec.Template.Annotations[k])
			}
		}
	})

	// Test Pod Spec
	t.Run("Validates Pod Spec", func(t *testing.T) {
		podSpec := statefulSet.Spec.Template.Spec

		if podSpec.ServiceAccountName != "spire-server" {
			t.Errorf("Expected service account name 'spire-server', got %q", podSpec.ServiceAccountName)
		}

		// Check volume count
		expectedVolumeCount := 5
		if len(podSpec.Volumes) != expectedVolumeCount {
			t.Errorf("Expected %d volumes, got %d", expectedVolumeCount, len(podSpec.Volumes))
		}

		// Check containers count
		expectedContainerCount := 2
		if len(podSpec.Containers) != expectedContainerCount {
			t.Errorf("Expected %d containers, got %d", expectedContainerCount, len(podSpec.Containers))
		}
	})

	// Test SPIRE server container
	t.Run("Validates SPIRE server container", func(t *testing.T) {
		spireServerContainer := findContainerByName(statefulSet.Spec.Template.Spec.Containers, "spire-server")
		if spireServerContainer == nil {
			t.Fatalf("spire-server container not found")
		}

		// Check image
		if spireServerContainer.Image != utils.GetSpireServerImage() {
			t.Errorf("Expected image %q, got %q", utils.GetSpireServerImage(), spireServerContainer.Image)
		}

		// Check arguments
		expectedArgs := []string{"-expandEnv", "-config", "/run/spire/config/server.conf"}
		if !reflect.DeepEqual(spireServerContainer.Args, expectedArgs) {
			t.Errorf("Expected args %v, got %v", expectedArgs, spireServerContainer.Args)
		}

		// Check ports
		if len(spireServerContainer.Ports) != 2 {
			t.Errorf("Expected 2 ports, got %d", len(spireServerContainer.Ports))
		}

		// Check environment variables
		if len(spireServerContainer.Env) != 1 {
			t.Errorf("Expected 1 environment variable, got %d", len(spireServerContainer.Env))
		}

		// Check volume mounts
		expectedVolumeMountCount := 4
		if len(spireServerContainer.VolumeMounts) != expectedVolumeMountCount {
			t.Errorf("Expected %d volume mounts, got %d", expectedVolumeMountCount, len(spireServerContainer.VolumeMounts))
		}

		// Check liveness probe
		if spireServerContainer.LivenessProbe == nil {
			t.Fatalf("LivenessProbe not configured")
		}

		// Check readiness probe
		if spireServerContainer.ReadinessProbe == nil {
			t.Fatalf("ReadinessProbe not configured")
		}
	})

	// Test controller manager container
	t.Run("Validates controller manager container", func(t *testing.T) {
		controllerContainer := findContainerByName(statefulSet.Spec.Template.Spec.Containers, "spire-controller-manager")
		if controllerContainer == nil {
			t.Fatalf("spire-controller-manager container not found")
		}

		// Check image
		if controllerContainer.Image != utils.GetSpireControllerManagerImage() {
			t.Errorf("Expected image %q, got %q", utils.GetSpireControllerManagerImage(), controllerContainer.Image)
		}

		// Check arguments
		expectedArgs := []string{"--config=controller-manager-config.yaml"}
		if !reflect.DeepEqual(controllerContainer.Args, expectedArgs) {
			t.Errorf("Expected args %v, got %v", expectedArgs, controllerContainer.Args)
		}

		// Check environment variables
		if len(controllerContainer.Env) != 1 || controllerContainer.Env[0].Name != "ENABLE_WEBHOOKS" || controllerContainer.Env[0].Value != "true" {
			t.Errorf("Expected environment variable ENABLE_WEBHOOKS=true, got %v", controllerContainer.Env)
		}

		// Check volume mounts
		expectedVolumeMountCount := 3
		if len(controllerContainer.VolumeMounts) != expectedVolumeMountCount {
			t.Errorf("Expected %d volume mounts, got %d", expectedVolumeMountCount, len(controllerContainer.VolumeMounts))
		}

		// Check liveness probe
		if controllerContainer.LivenessProbe == nil {
			t.Fatalf("LivenessProbe not configured")
		}

		// Check readiness probe
		if controllerContainer.ReadinessProbe == nil {
			t.Fatalf("ReadinessProbe not configured")
		}
	})

	// Test volume claims templates
	t.Run("Validates volume claim templates", func(t *testing.T) {
		if len(statefulSet.Spec.VolumeClaimTemplates) != 1 {
			t.Fatalf("Expected 1 volume claim template, got %d", len(statefulSet.Spec.VolumeClaimTemplates))
		}

		pvc := statefulSet.Spec.VolumeClaimTemplates[0]
		if pvc.Name != "spire-data" {
			t.Errorf("Expected volume claim name 'spire-data', got %q", pvc.Name)
		}

		if len(pvc.Spec.AccessModes) != 1 || pvc.Spec.AccessModes[0] != corev1.ReadWriteOnce {
			t.Errorf("Expected access mode ReadWriteOnce, got %v", pvc.Spec.AccessModes)
		}

		// Default should have no storage class set (uses cluster default)
		if pvc.Spec.StorageClassName != nil {
			t.Errorf("Expected nil storage class name for default config, got %v", *pvc.Spec.StorageClassName)
		}

		storageRequest := pvc.Spec.Resources.Requests[corev1.ResourceStorage]
		expectedStorage := resource.MustParse("1Gi")
		if !storageRequest.Equal(expectedStorage) {
			t.Errorf("Expected storage request %v, got %v", expectedStorage, storageRequest)
		}
	})

	// Test custom persistence settings (AccessMode and StorageClass)
	t.Run("Validates custom persistence settings", func(t *testing.T) {
		customStorageClass := "fast-ssd"
		configWithPersistence := &v1alpha1.SpireServerSpec{
			Persistence: v1alpha1.Persistence{
				Size:         "10Gi",
				AccessMode:   "ReadWriteOncePod",
				StorageClass: customStorageClass,
			},
		}

		customStatefulSet := GenerateSpireServerStatefulSet(configWithPersistence, serverConfigHash, controllerConfigHash, "")
		pvc := customStatefulSet.Spec.VolumeClaimTemplates[0]

		// Check AccessMode
		if len(pvc.Spec.AccessModes) != 1 || pvc.Spec.AccessModes[0] != corev1.ReadWriteOncePod {
			t.Errorf("Expected access mode ReadWriteOncePod, got %v", pvc.Spec.AccessModes)
		}

		// Check StorageClassName
		if pvc.Spec.StorageClassName == nil || *pvc.Spec.StorageClassName != customStorageClass {
			var actualStorageClass string
			if pvc.Spec.StorageClassName != nil {
				actualStorageClass = *pvc.Spec.StorageClassName
			}
			t.Errorf("Expected storage class name %q, got %q", customStorageClass, actualStorageClass)
		}

		// Check Size
		storageRequest := pvc.Spec.Resources.Requests[corev1.ResourceStorage]
		expectedStorage := resource.MustParse("10Gi")
		if !storageRequest.Equal(expectedStorage) {
			t.Errorf("Expected storage request %v, got %v", expectedStorage, storageRequest)
		}
	})

	// Test ReadWriteMany access mode
	t.Run("Validates ReadWriteMany access mode", func(t *testing.T) {
		configWithRWX := &v1alpha1.SpireServerSpec{
			Persistence: v1alpha1.Persistence{
				Size:       "1Gi",
				AccessMode: "ReadWriteMany",
			},
		}

		rwxStatefulSet := GenerateSpireServerStatefulSet(configWithRWX, serverConfigHash, controllerConfigHash, "")
		pvc := rwxStatefulSet.Spec.VolumeClaimTemplates[0]

		if len(pvc.Spec.AccessModes) != 1 || pvc.Spec.AccessModes[0] != corev1.ReadWriteMany {
			t.Errorf("Expected access mode ReadWriteMany, got %v", pvc.Spec.AccessModes)
		}
	})

	// Test persistence with custom StorageClass
	t.Run("Validates persistence with custom StorageClass", func(t *testing.T) {
		customStorageClass := "premium-storage"
		configWithCustomStorageClass := &v1alpha1.SpireServerSpec{
			Persistence: v1alpha1.Persistence{
				Size:         "1Gi",
				AccessMode:   "ReadWriteOnce",
				StorageClass: customStorageClass,
			},
		}

		storageClassStatefulSet := GenerateSpireServerStatefulSet(configWithCustomStorageClass, serverConfigHash, controllerConfigHash, "")
		pvc := storageClassStatefulSet.Spec.VolumeClaimTemplates[0]

		// Verify AccessMode is set correctly
		if len(pvc.Spec.AccessModes) != 1 || pvc.Spec.AccessModes[0] != corev1.ReadWriteOnce {
			t.Errorf("Expected access mode ReadWriteOnce, got %v", pvc.Spec.AccessModes)
		}

		// Verify StorageClassName is set correctly
		if pvc.Spec.StorageClassName == nil || *pvc.Spec.StorageClassName != customStorageClass {
			var actualStorageClass string
			if pvc.Spec.StorageClassName != nil {
				actualStorageClass = *pvc.Spec.StorageClassName
			}
			t.Errorf("Expected storage class name %q, got %q", customStorageClass, actualStorageClass)
		}
	})

	// Test with nil labels
	t.Run("Handles nil labels gracefully", func(t *testing.T) {
		configWithNilLabels := &v1alpha1.SpireServerSpec{
			Persistence: v1alpha1.Persistence{
				Size:       "1Gi",
				AccessMode: "ReadWriteOnce",
			},
			CommonConfig: v1alpha1.CommonConfig{
				Labels: nil,
			},
		}

		statefulSet := GenerateSpireServerStatefulSet(configWithNilLabels, serverConfigHash, controllerConfigHash, "")

		// Verify we have all standard labels
		expectedLabels := utils.SpireServerLabels(nil)

		for k, v := range expectedLabels {
			if statefulSet.Labels[k] != v {
				t.Errorf("Expected label %q to be %q, got %q", k, v, statefulSet.Labels[k])
			}
		}
	})

	// Test with empty labels map
	t.Run("Handles empty labels map gracefully", func(t *testing.T) {
		configWithEmptyLabels := &v1alpha1.SpireServerSpec{
			Persistence: v1alpha1.Persistence{
				Size:       "1Gi",
				AccessMode: "ReadWriteOnce",
			},
			CommonConfig: v1alpha1.CommonConfig{
				Labels: map[string]string{},
			},
		}

		statefulSet := GenerateSpireServerStatefulSet(configWithEmptyLabels, serverConfigHash, controllerConfigHash, "")

		// Verify we have all standard labels
		expectedLabels := utils.SpireServerLabels(nil)

		for k, v := range expectedLabels {
			if statefulSet.Labels[k] != v {
				t.Errorf("Expected label %q to be %q, got %q", k, v, statefulSet.Labels[k])
			}
		}
	})

	// Test against a reference implementation to ensure no regressions
	t.Run("Matches reference implementation", func(t *testing.T) {
		expected := createReferenceStatefulSet(config, serverConfigHash, controllerConfigHash)

		// Help pinpoint differences if there are any
		if !reflect.DeepEqual(statefulSet.ObjectMeta, expected.ObjectMeta) {
			t.Errorf("ObjectMeta differs")
		}

		if !reflect.DeepEqual(statefulSet.Spec.Replicas, expected.Spec.Replicas) {
			t.Errorf("Replicas differs: got %v, expected %v", *statefulSet.Spec.Replicas, *expected.Spec.Replicas)
		}

		if !reflect.DeepEqual(statefulSet.Spec.ServiceName, expected.Spec.ServiceName) {
			t.Errorf("ServiceName differs: got %v, expected %v", statefulSet.Spec.ServiceName, expected.Spec.ServiceName)
		}
	})
}

func TestGenerateSpireServerStatefulSetWithTLSSecret(t *testing.T) {
	serverConfigHash := "test-server-hash"
	controllerConfigHash := "test-controller-hash"

	t.Run("Adds TLS Secret volume and mount at fixed path", func(t *testing.T) {
		config := &v1alpha1.SpireServerSpec{
			Persistence: v1alpha1.Persistence{
				Size: "1Gi",
			},
			Datastore: v1alpha1.DataStore{
				DatabaseType:     "postgres",
				ConnectionString: "dbname=spire user=spire host=postgres.example.com sslmode=verify-full sslrootcert=/run/spire/db/certs/ca.crt",
				TLSSecretName:    "postgres-tls-certs",
			},
		}

		statefulSet := GenerateSpireServerStatefulSet(config, serverConfigHash, controllerConfigHash, "")
		podSpec := statefulSet.Spec.Template.Spec

		// Check that we have 6 volumes (5 base + 1 TLS)
		expectedVolumeCount := 6
		if len(podSpec.Volumes) != expectedVolumeCount {
			t.Errorf("Expected %d volumes, got %d", expectedVolumeCount, len(podSpec.Volumes))
		}

		// Find the db-certs volume
		var dbTLSVolume *corev1.Volume
		for i := range podSpec.Volumes {
			if podSpec.Volumes[i].Name == "db-certs" {
				dbTLSVolume = &podSpec.Volumes[i]
				break
			}
		}

		if dbTLSVolume == nil {
			t.Fatal("db-certs volume not found")
		}

		if dbTLSVolume.VolumeSource.Secret == nil {
			t.Fatal("db-certs volume should be a Secret volume")
		}

		if dbTLSVolume.VolumeSource.Secret.SecretName != "postgres-tls-certs" {
			t.Errorf("Expected secret name 'postgres-tls-certs', got %q", dbTLSVolume.VolumeSource.Secret.SecretName)
		}

		// Check the spire-server container has the TLS volume mount
		spireServerContainer := findContainerByName(podSpec.Containers, "spire-server")
		if spireServerContainer == nil {
			t.Fatal("spire-server container not found")
		}

		// Should have 5 volume mounts (4 base + 1 TLS)
		expectedVolumeMountCount := 5
		if len(spireServerContainer.VolumeMounts) != expectedVolumeMountCount {
			t.Errorf("Expected %d volume mounts, got %d", expectedVolumeMountCount, len(spireServerContainer.VolumeMounts))
		}

		// Find the db-certs volume mount
		var dbTLSMount *corev1.VolumeMount
		for i := range spireServerContainer.VolumeMounts {
			if spireServerContainer.VolumeMounts[i].Name == "db-certs" {
				dbTLSMount = &spireServerContainer.VolumeMounts[i]
				break
			}
		}

		if dbTLSMount == nil {
			t.Fatal("db-certs volume mount not found")
		}

		// Mount path should always be the fixed path
		if dbTLSMount.MountPath != DBTLSMountPath {
			t.Errorf("Expected mount path %q, got %q", DBTLSMountPath, dbTLSMount.MountPath)
		}
	})

	t.Run("Does not add TLS volume when TLSSecretName is empty", func(t *testing.T) {
		config := &v1alpha1.SpireServerSpec{
			Persistence: v1alpha1.Persistence{
				Size: "1Gi",
			},
			Datastore: v1alpha1.DataStore{
				DatabaseType:     "postgres",
				ConnectionString: "dbname=spire user=spire host=postgres.example.com sslmode=disable",
				TLSSecretName:    "",
			},
		}

		statefulSet := GenerateSpireServerStatefulSet(config, serverConfigHash, controllerConfigHash, "")
		podSpec := statefulSet.Spec.Template.Spec

		// Should have 5 volumes (no TLS volume)
		expectedVolumeCount := 5
		if len(podSpec.Volumes) != expectedVolumeCount {
			t.Errorf("Expected %d volumes, got %d", expectedVolumeCount, len(podSpec.Volumes))
		}

		// Ensure no db-certs volume exists
		for _, volume := range podSpec.Volumes {
			if volume.Name == "db-certs" {
				t.Error("db-certs volume should not exist when TLSSecretName is empty")
			}
		}
	})
}

// Helper function to find a container by name
func findContainerByName(containers []corev1.Container, name string) *corev1.Container {
	for i := range containers {
		if containers[i].Name == name {
			return &containers[i]
		}
	}
	return nil
}

// Helper function creating a reference implementation of the expected StatefulSet
// This is essentially a copy of the function being tested, used to detect regressions
func createReferenceStatefulSet(config *v1alpha1.SpireServerSpec, spireServerConfigMapHash string,
	SpireControllerManagerConfigMapHash string) *appsv1.StatefulSet {
	// Use the same standardized labeling as the actual implementation
	labels := utils.SpireServerLabels(config.Labels)

	// For selectors, we need only the core identifying labels (without custom user labels)
	selectorLabels := map[string]string{
		"app.kubernetes.io/name":      labels["app.kubernetes.io/name"],
		"app.kubernetes.io/instance":  labels["app.kubernetes.io/instance"],
		"app.kubernetes.io/component": labels["app.kubernetes.io/component"],
	}

	// Handle persistence settings (Persistence is required, so fields are always present)
	volumeAccessMode := corev1.PersistentVolumeAccessMode(config.Persistence.AccessMode)
	var storageClassName *string
	if config.Persistence.StorageClass != "" {
		storageClassName = ptr.To(config.Persistence.StorageClass)
	}

	return &appsv1.StatefulSet{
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
							VolumeMounts: []corev1.VolumeMount{
								{Name: "spire-server-socket", MountPath: "/tmp/spire-server/private"},
								{Name: "spire-config", MountPath: "/run/spire/config", ReadOnly: true},
								{Name: "spire-data", MountPath: "/run/spire/data"},
								{Name: "server-tmp", MountPath: "/tmp"},
							},
						},
						{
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
						},
					},
					Volumes: []corev1.Volume{
						{Name: "server-tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
						{Name: "spire-config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "spire-server"}}}},
						{Name: "spire-server-socket", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
						{Name: "spire-controller-manager-tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
						{Name: "controller-manager-config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "spire-controller-manager"}}}},
					},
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
								corev1.ResourceStorage: resource.MustParse(config.Persistence.Size),
							},
						},
					},
				},
			},
		},
	}
}

func TestAddFederationConfigurationToStatefulSet(t *testing.T) {
	tests := []struct {
		name               string
		federation         *v1alpha1.FederationConfig
		expectVolume       bool
		expectVolumeMount  bool
		expectedSecretName string
	}{
		{
			name: "Federation with ServingCert using service CA certificate",
			federation: &v1alpha1.FederationConfig{
				BundleEndpoint: v1alpha1.BundleEndpointConfig{
					Profile: v1alpha1.HttpsWebProfile,
					HttpsWeb: &v1alpha1.HttpsWebConfig{
						ServingCert: &v1alpha1.ServingCertConfig{},
					},
				},
			},
			expectVolume:       true,
			expectVolumeMount:  true,
			expectedSecretName: utils.SpireServerServingCertName,
		},
		{
			name: "Federation with ACME (no volume needed)",
			federation: &v1alpha1.FederationConfig{
				BundleEndpoint: v1alpha1.BundleEndpointConfig{
					Profile: v1alpha1.HttpsWebProfile,
					HttpsWeb: &v1alpha1.HttpsWebConfig{
						Acme: &v1alpha1.AcmeConfig{
							DirectoryUrl: "https://acme-v02.api.letsencrypt.org/directory",
							DomainName:   "example.org",
							Email:        "admin@example.org",
							TosAccepted:  "true",
						},
					},
				},
			},
			expectVolume:      false,
			expectVolumeMount: false,
		},
		{
			name: "Federation with https_spiffe (no volume needed)",
			federation: &v1alpha1.FederationConfig{
				BundleEndpoint: v1alpha1.BundleEndpointConfig{
					Profile: v1alpha1.HttpsSpiffeProfile,
				},
			},
			expectVolume:      false,
			expectVolumeMount: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a basic StatefulSet
			sts := &appsv1.StatefulSet{
				Spec: appsv1.StatefulSetSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:         "spire-server",
									VolumeMounts: []corev1.VolumeMount{},
								},
							},
							Volumes: []corev1.Volume{},
						},
					},
				},
			}

			// Add federation configuration
			addFederationConfigurationToStatefulSet(sts, tt.federation)

			// Check volume
			volumeFound := false
			var foundVolume *corev1.Volume
			for i := range sts.Spec.Template.Spec.Volumes {
				if sts.Spec.Template.Spec.Volumes[i].Name == "spire-server-tls" {
					volumeFound = true
					foundVolume = &sts.Spec.Template.Spec.Volumes[i]
					break
				}
			}

			if tt.expectVolume != volumeFound {
				t.Errorf("Expected volume presence: %v, got: %v", tt.expectVolume, volumeFound)
			}

			if tt.expectVolume && foundVolume != nil {
				// Verify the secret name
				if foundVolume.VolumeSource.Secret == nil {
					t.Fatal("Expected volume to be from Secret, got nil")
				}
				if foundVolume.VolumeSource.Secret.SecretName != tt.expectedSecretName {
					t.Errorf("Expected secret name %q, got %q", tt.expectedSecretName, foundVolume.VolumeSource.Secret.SecretName)
				}
			}

			// Check volume mount
			volumeMountFound := false
			var foundVolumeMount *corev1.VolumeMount
			for i := range sts.Spec.Template.Spec.Containers[0].VolumeMounts {
				if sts.Spec.Template.Spec.Containers[0].VolumeMounts[i].Name == "spire-server-tls" {
					volumeMountFound = true
					foundVolumeMount = &sts.Spec.Template.Spec.Containers[0].VolumeMounts[i]
					break
				}
			}

			if tt.expectVolumeMount != volumeMountFound {
				t.Errorf("Expected volume mount presence: %v, got: %v", tt.expectVolumeMount, volumeMountFound)
			}

			if tt.expectVolumeMount && foundVolumeMount != nil {
				// Verify the mount path
				expectedPath := "/run/spire/server-tls"
				if foundVolumeMount.MountPath != expectedPath {
					t.Errorf("Expected mount path %q, got %q", expectedPath, foundVolumeMount.MountPath)
				}
				if !foundVolumeMount.ReadOnly {
					t.Error("Expected volume mount to be read-only")
				}
			}
		})
	}
}

func TestGenerateSpireServerStatefulSetWithFederation(t *testing.T) {
	tests := []struct {
		name                 string
		federation           *v1alpha1.FederationConfig
		expectedVolumeCount  int
		expectedPortCount    int
		expectTLSVolume      bool
		expectFederationPort bool
	}{
		{
			name:                 "Without federation",
			federation:           nil,
			expectedVolumeCount:  5,
			expectedPortCount:    2, // grpc, healthz only
			expectTLSVolume:      false,
			expectFederationPort: false,
		},
		{
			name: "With https_spiffe federation",
			federation: &v1alpha1.FederationConfig{
				BundleEndpoint: v1alpha1.BundleEndpointConfig{
					Profile: v1alpha1.HttpsSpiffeProfile,
				},
			},
			expectedVolumeCount:  5, // No additional volume needed for https_spiffe
			expectedPortCount:    3, // grpc, healthz, federation
			expectTLSVolume:      false,
			expectFederationPort: true,
		},
		{
			name: "With https_web federation and ServingCert",
			federation: &v1alpha1.FederationConfig{
				BundleEndpoint: v1alpha1.BundleEndpointConfig{
					Profile: v1alpha1.HttpsWebProfile,
					HttpsWeb: &v1alpha1.HttpsWebConfig{
						ServingCert: &v1alpha1.ServingCertConfig{},
					},
				},
			},
			expectedVolumeCount:  6, // One additional volume for TLS cert
			expectedPortCount:    3,
			expectTLSVolume:      true,
			expectFederationPort: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &v1alpha1.SpireServerSpec{
				Persistence: v1alpha1.Persistence{
					Size:         "1Gi",
					AccessMode:   "ReadWriteOnce",
					StorageClass: "",
				},
				Federation: tt.federation,
			}

			sts := GenerateSpireServerStatefulSet(config, "test-hash", "test-hash", "")

			// Check volume count
			if len(sts.Spec.Template.Spec.Volumes) != tt.expectedVolumeCount {
				t.Errorf("Expected %d volumes, got %d", tt.expectedVolumeCount, len(sts.Spec.Template.Spec.Volumes))
			}

			// Check for TLS volume
			tlsVolumeFound := false
			for _, vol := range sts.Spec.Template.Spec.Volumes {
				if vol.Name == "spire-server-tls" {
					tlsVolumeFound = true
					break
				}
			}
			if tt.expectTLSVolume != tlsVolumeFound {
				t.Errorf("Expected TLS volume presence: %v, got: %v", tt.expectTLSVolume, tlsVolumeFound)
			}

			// Check ports
			spireServerContainer := findContainerByName(sts.Spec.Template.Spec.Containers, "spire-server")
			if spireServerContainer == nil {
				t.Fatal("spire-server container not found")
			}

			if len(spireServerContainer.Ports) != tt.expectedPortCount {
				t.Errorf("Expected %d ports, got %d", tt.expectedPortCount, len(spireServerContainer.Ports))
			}

			// Check for federation port (only when federation is configured)
			federationPortFound := false
			for _, port := range spireServerContainer.Ports {
				if port.Name == "federation" {
					federationPortFound = true
					if port.ContainerPort != 8443 {
						t.Errorf("Expected federation port to be 8443, got %d", port.ContainerPort)
					}
					if port.Protocol != corev1.ProtocolTCP {
						t.Errorf("Expected federation port protocol to be TCP, got %s", port.Protocol)
					}
					break
				}
			}

			if tt.expectFederationPort != federationPortFound {
				t.Errorf("Expected federation port presence: %v, got: %v", tt.expectFederationPort, federationPortFound)
			}
		})
	}
}

// newStatefulSetTestReconciler creates a reconciler for StatefulSet tests
func newStatefulSetTestReconciler(fakeClient *fakes.FakeCustomCtrlClient) *SpireServerReconciler {
	scheme := runtime.NewScheme()
	_ = v1alpha1.AddToScheme(scheme)
	_ = appsv1.AddToScheme(scheme)
	return &SpireServerReconciler{
		ctrlClient:    fakeClient,
		ctx:           context.Background(),
		log:           logr.Discard(),
		scheme:        scheme,
		eventRecorder: record.NewFakeRecorder(100),
	}
}

// TestReconcileStatefulSet tests all StatefulSet reconciliation scenarios
func TestReconcileStatefulSet(t *testing.T) {
	tests := []struct {
		name           string
		notFound       bool
		getError       error
		createError    error
		updateError    error
		createOnlyMode bool
		useEmptyScheme bool
		expectError    bool
		expectCreate   bool
		expectUpdate   bool
	}{
		{name: "create success", notFound: true, expectCreate: true},
		{name: "create error", notFound: true, createError: errors.New("create failed"), expectError: true},
		{name: "get error", getError: errors.New("connection refused"), expectError: true},
		{name: "update success", expectUpdate: true},
		{name: "create only mode skips update", createOnlyMode: true},
		{name: "set controller ref error", useEmptyScheme: true, expectError: true},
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
				reconciler = newStatefulSetTestReconciler(fakeClient)
			}

			server := &v1alpha1.SpireServer{
				ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "test-uid"},
				Spec: v1alpha1.SpireServerSpec{
					Persistence:  v1alpha1.Persistence{Size: "1Gi", AccessMode: "ReadWriteOnce"},
					CommonConfig: v1alpha1.CommonConfig{Labels: map[string]string{"new": "label"}},
				},
			}

			if tt.notFound {
				fakeClient.GetReturns(kerrors.NewNotFound(schema.GroupResource{}, "spire-server"))
			} else if tt.getError != nil {
				fakeClient.GetReturns(tt.getError)
			} else {
				existingSts := &appsv1.StatefulSet{
					ObjectMeta: metav1.ObjectMeta{
						Name: "spire-server", Namespace: utils.GetOperatorNamespace(),
						ResourceVersion: "123", Labels: map[string]string{"old": "label", utils.AppManagedByLabelKey: utils.AppManagedByLabelValue},
					},
					Spec: appsv1.StatefulSetSpec{Replicas: ptr.To(int32(1))},
				}
				fakeClient.GetStub = func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
					if sts, ok := obj.(*appsv1.StatefulSet); ok {
						*sts = *existingSts
					}
					return nil
				}
			}
			fakeClient.CreateReturns(tt.createError)
			fakeClient.UpdateReturns(tt.updateError)

			statusMgr := status.NewManager(fakeClient)
			err := reconciler.reconcileStatefulSet(context.Background(), server, statusMgr, tt.createOnlyMode, "server-hash", "controller-hash", "")

			if tt.expectError && err == nil {
				t.Error("Expected error but got none")
			}
			if !tt.expectError && err != nil {
				t.Errorf("Expected no error, got: %v", err)
			}
			if tt.expectCreate && fakeClient.CreateCallCount() != 1 {
				t.Errorf("Expected Create called once, got %d", fakeClient.CreateCallCount())
			}
			if tt.expectUpdate && fakeClient.UpdateCallCount() != 1 {
				t.Errorf("Expected Update called once, got %d", fakeClient.UpdateCallCount())
			}
			if tt.createOnlyMode && fakeClient.UpdateCallCount() != 0 {
				t.Error("Expected Update not called in create-only mode")
			}
		})
	}
}

func TestGenerateStatefulSet_VaultK8sAuth(t *testing.T) {
	config := &v1alpha1.SpireServerSpec{
		Persistence: v1alpha1.Persistence{
			Size:       "1Gi",
			AccessMode: "ReadWriteOnce",
		},
		UpstreamAuthority: &v1alpha1.UpstreamAuthorityConfig{
			Vault: &v1alpha1.UpstreamAuthorityVault{
				VaultAddr: "https://vault.example.org/",
				K8sAuth: &v1alpha1.VaultK8sAuthConfig{
					K8sAuthRoleName: "spire-role",
					Audience:        "vault",
				},
			},
		},
	}

	sts := GenerateSpireServerStatefulSet(config, "hash1", "hash2", "")

	var foundVolume bool
	for _, vol := range sts.Spec.Template.Spec.Volumes {
		if vol.Name == "vault-token" {
			foundVolume = true
			if vol.Projected == nil {
				t.Fatal("Expected projected volume source for vault-token")
			}
			if len(vol.Projected.Sources) != 1 {
				t.Fatalf("Expected 1 projection source, got %d", len(vol.Projected.Sources))
			}
			sat := vol.Projected.Sources[0].ServiceAccountToken
			if sat == nil {
				t.Fatal("Expected ServiceAccountToken projection")
			}
			if sat.Audience != "vault" {
				t.Errorf("Expected audience %q, got %q", "vault", sat.Audience)
			}
			if sat.Path != "vault" {
				t.Errorf("Expected path %q, got %q", "vault", sat.Path)
			}
			if *sat.ExpirationSeconds != 600 {
				t.Errorf("Expected expiration 600, got %d", *sat.ExpirationSeconds)
			}
		}
	}
	if !foundVolume {
		t.Error("vault-token volume not found")
	}

	spireContainer := findContainerByName(sts.Spec.Template.Spec.Containers, "spire-server")
	if spireContainer == nil {
		t.Fatal("spire-server container not found")
	}
	var foundMount bool
	for _, mount := range spireContainer.VolumeMounts {
		if mount.Name == "vault-token" {
			foundMount = true
			if mount.MountPath != "/var/run/secrets/tokens" {
				t.Errorf("Expected mount path %q, got %q", "/var/run/secrets/tokens", mount.MountPath)
			}
			if !mount.ReadOnly {
				t.Error("Expected vault-token mount to be read-only")
			}
		}
	}
	if !foundMount {
		t.Error("vault-token volume mount not found")
	}
}

func TestGenerateStatefulSet_VaultCACert(t *testing.T) {
	config := &v1alpha1.SpireServerSpec{
		Persistence: v1alpha1.Persistence{
			Size:       "1Gi",
			AccessMode: "ReadWriteOnce",
		},
		UpstreamAuthority: &v1alpha1.UpstreamAuthorityConfig{
			Vault: &v1alpha1.UpstreamAuthorityVault{
				VaultAddr: "https://vault.example.org/",
				CACertSecretRef: &v1alpha1.SecretKeyReference{
					Name: "vault-ca",
					Key:  "ca.pem",
				},
				K8sAuth: &v1alpha1.VaultK8sAuthConfig{
					K8sAuthRoleName: "spire-role",
				},
			},
		},
	}

	sts := GenerateSpireServerStatefulSet(config, "hash1", "hash2", "")

	var foundVolume bool
	for _, vol := range sts.Spec.Template.Spec.Volumes {
		if vol.Name == "upstream-ca" {
			foundVolume = true
			if vol.Secret == nil {
				t.Fatal("Expected secret volume source for upstream-ca")
			}
			if vol.Secret.SecretName != "vault-ca" {
				t.Errorf("Expected secret name %q, got %q", "vault-ca", vol.Secret.SecretName)
			}
			if len(vol.Secret.Items) != 1 || vol.Secret.Items[0].Key != "ca.pem" || vol.Secret.Items[0].Path != "ca.crt" {
				t.Errorf("Expected item mapping ca.pem -> ca.crt, got %v", vol.Secret.Items)
			}
		}
	}
	if !foundVolume {
		t.Error("upstream-ca volume not found")
	}

	spireContainer := findContainerByName(sts.Spec.Template.Spec.Containers, "spire-server")
	var foundMount bool
	for _, mount := range spireContainer.VolumeMounts {
		if mount.Name == "upstream-ca" {
			foundMount = true
			if mount.MountPath != "/run/spire/upstream-ca" {
				t.Errorf("Expected mount path %q, got %q", "/run/spire/upstream-ca", mount.MountPath)
			}
			if !mount.ReadOnly {
				t.Error("Expected upstream-ca mount to be read-only")
			}
		}
	}
	if !foundMount {
		t.Error("upstream-ca volume mount not found")
	}
}

func TestGenerateStatefulSet_CertManager(t *testing.T) {
	config := &v1alpha1.SpireServerSpec{
		Persistence: v1alpha1.Persistence{
			Size:       "1Gi",
			AccessMode: "ReadWriteOnce",
		},
		UpstreamAuthority: &v1alpha1.UpstreamAuthorityConfig{
			CertManager: &v1alpha1.UpstreamAuthorityCertManager{
				Namespace:  "cert-manager",
				IssuerName: "spire-ca",
			},
		},
	}

	sts := GenerateSpireServerStatefulSet(config, "hash1", "hash2", "")

	for _, vol := range sts.Spec.Template.Spec.Volumes {
		if vol.Name == "vault-token" || vol.Name == "upstream-ca" {
			t.Errorf("Unexpected volume %q for cert-manager upstream authority", vol.Name)
		}
	}
}

func TestGenerateStatefulSet_NoUpstreamAuthority(t *testing.T) {
	config := &v1alpha1.SpireServerSpec{
		Persistence: v1alpha1.Persistence{
			Size:       "1Gi",
			AccessMode: "ReadWriteOnce",
		},
	}

	sts := GenerateSpireServerStatefulSet(config, "hash1", "hash2", "")

	for _, vol := range sts.Spec.Template.Spec.Volumes {
		if vol.Name == "vault-token" || vol.Name == "upstream-ca" {
			t.Errorf("Unexpected volume %q when no upstream authority configured", vol.Name)
		}
	}
}

func TestDownstreamCredentialMounts(t *testing.T) {
	t.Setenv("OPERATOR_NAMESPACE", nestedTestNamespace)
	server, _ := nestedFixture()
	server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters = append(server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters, v1alpha1.DownstreamCluster{Name: nestedTestSecondCluster})
	sts := GenerateSpireServerStatefulSet(&server.Spec, "config", "scm", "")
	pod := sts.Spec.Template.Spec
	if sts.Spec.Template.Annotations[securityv1.RequiredSCCAnnotation] != utils.RestrictedV2SCCName {
		t.Fatal("SCC changed")
	}
	for _, container := range pod.Containers {
		if container.SecurityContext == nil || container.SecurityContext.ReadOnlyRootFilesystem == nil || !*container.SecurityContext.ReadOnlyRootFilesystem {
			t.Fatal("read-only root lost")
		}
		if container.SecurityContext.Privileged != nil && *container.SecurityContext.Privileged {
			t.Fatal("privileged container introduced")
		}
	}
	for _, cluster := range server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters {
		volumeName := downstreamVolumeName(cluster)
		if len(volumeName) > 63 {
			t.Fatal("volume name too long")
		}
		foundVolume, foundMount := false, false
		for _, volume := range pod.Volumes {
			if volume.HostPath != nil {
				t.Fatal("hostPath introduced")
			}
			if volume.Name == volumeName {
				foundVolume = true
				if volume.Secret == nil || volume.Secret.SecretName != "nested-spire-"+cluster.Name+"-kubeconfig" || !reflect.DeepEqual(volume.Secret.Items, []corev1.KeyToPath{{Key: downstreamKubeConfigKey, Path: downstreamKubeConfigKey}}) {
					t.Fatal("wrong credential projection")
				}
			}
		}
		for _, container := range pod.Containers {
			for _, mount := range container.VolumeMounts {
				if mount.Name == volumeName {
					foundMount = true
					if container.Name != "spire-server" || !mount.ReadOnly || mount.SubPath != "" || mount.MountPath != "/run/spire/kubeconfigs/"+cluster.Name {
						t.Fatal("credentials exposed to wrong container or not hot-reloadable")
					}
				}
			}
		}
		if !foundVolume || !foundMount {
			t.Fatal("missing credential mount")
		}
	}
	server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[0], server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[1] = server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[1], server.Spec.NodeAttestor.ExternalK8sPSAT.Clusters[0]
	if !reflect.DeepEqual(sts, GenerateSpireServerStatefulSet(&server.Spec, "config", "scm", "")) {
		t.Fatal("order-only pod churn")
	}
	server.Spec.NodeAttestor = nil
	local := GenerateSpireServerStatefulSet(&server.Spec, "config", "scm", "")
	if len(local.Spec.Template.Spec.Volumes) != len(pod.Volumes)-2 {
		t.Fatal("removed registrations left credential volumes")
	}
}
func TestUpstreamSidecarSecurityAndVolumes(t *testing.T) {
	t.Setenv("RELATED_IMAGE_SPIRE_AGENT", "example.org/spire-agent:test")
	server := upstreamTestServer()
	sts := GenerateSpireServerStatefulSet(&server.Spec, "server", "manager", "upstream")
	pod := sts.Spec.Template.Spec
	if pod.ServiceAccountName != "spire-server" || sts.Spec.Template.Annotations[securityv1.RequiredSCCAnnotation] != utils.RestrictedV2SCCName {
		t.Fatal("changed service account or SCC")
	}
	if pod.ShareProcessNamespace == nil || !*pod.ShareProcessNamespace || pod.HostPID || pod.HostNetwork {
		t.Fatal("invalid process/network namespace")
	}
	if len(pod.Containers) != 3 {
		t.Fatalf("got %d containers", len(pod.Containers))
	}
	agent := pod.Containers[2]
	if agent.Name != upstreamAgentName || agent.Image != "example.org/spire-agent:test" {
		t.Fatal("incorrect sidecar image/name")
	}
	sc := agent.SecurityContext
	if sc == nil || !ptr.Deref(sc.ReadOnlyRootFilesystem, false) || ptr.Deref(sc.AllowPrivilegeEscalation, true) || !ptr.Deref(sc.RunAsNonRoot, false) || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault || !reflect.DeepEqual(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) || len(sc.Capabilities.Add) != 0 || ptr.Deref(sc.Privileged, false) {
		t.Fatalf("unsafe security context: %+v", sc)
	}
	if sc.RunAsUser != nil || sc.RunAsGroup != nil {
		t.Fatal("must inherit SCC-assigned UID/GID")
	}
	if agent.ReadinessProbe.HTTPGet.Port.IntVal != upstreamAgentHealthPort || agent.LivenessProbe.HTTPGet.Port.IntVal != upstreamAgentHealthPort {
		t.Fatal("probe/config port mismatch")
	}
	volumes := map[string]corev1.Volume{}
	for _, volume := range pod.Volumes {
		volumes[volume.Name] = volume
		if volume.HostPath != nil {
			t.Fatal("unexpected hostPath")
		}
	}
	token := volumes["upstream-token"].Projected.Sources[0].ServiceAccountToken
	if token.Audience != "spire-server" || *token.ExpirationSeconds != 600 || token.Path != upstreamAgentTokenName {
		t.Fatal("incorrect projected token")
	}
	if volumes["upstream-bundle"].Secret.SecretName != "upstream-bundle" {
		t.Fatal("incorrect trust Secret")
	}
	for _, mount := range agent.VolumeMounts {
		switch mount.Name {
		case "upstream-config", "upstream-bundle", "upstream-token":
			if !mount.ReadOnly {
				t.Errorf("%s must be read-only", mount.Name)
			}
		default:
			if mount.ReadOnly || volumes[mount.Name].EmptyDir == nil {
				t.Errorf("%s must be writable emptyDir", mount.Name)
			}
		}
	}
	if len(sts.Spec.VolumeClaimTemplates) != 1 {
		t.Fatal("agent must not add PVCs")
	}
	if sts.Spec.Template.Annotations[upstreamAgentConfigHashAnnotation] != "upstream" {
		t.Fatal("missing rollout hash")
	}
}

func TestReconcileStatefulSetReadinessAfterUpdate(t *testing.T) {
	const customLabelValue = "expected"
	for _, tc := range []struct {
		name           string
		upstreamBefore bool
		upstreamAfter  bool
		createOnly     bool
		metadataOnly   bool
		unchanged      bool
	}{
		{name: "enable upstream", upstreamAfter: true},
		{name: "update upstream", upstreamBefore: true, upstreamAfter: true},
		{name: "disable upstream", upstreamBefore: true},
		{name: "non-nested rollout"},
		{name: "create-only preserves health", upstreamAfter: true, createOnly: true},
		{name: "metadata repair preserves health", metadataOnly: true},
		{name: "unchanged preserves health", unchanged: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			server := upstreamTestServer()
			if tc.metadataOnly {
				server.Spec.Labels = map[string]string{"repair-label": customLabelValue}
			}
			upstream := server.Spec.UpstreamAuthority.DeepCopy()
			if !tc.upstreamBefore {
				server.Spec.UpstreamAuthority = nil
			}
			cached := GenerateSpireServerStatefulSet(&server.Spec, "server-hash", "controller-hash", "")
			cached.Generation = 1
			cached.ResourceVersion = "1"
			cached.Status = appsv1.StatefulSetStatus{ObservedGeneration: 1, ReadyReplicas: 1, UpdatedReplicas: 1, Replicas: 1}
			if tc.metadataOnly {
				cached.Labels = utils.SpireServerLabels(server.Spec.Labels)
				cached.Labels["repair-label"] = "old"
			}
			server.Spec.UpstreamAuthority = nil
			if tc.upstreamAfter {
				server.Spec.UpstreamAuthority = upstream
			}
			hash := "updated-server-hash"
			if tc.metadataOnly || tc.unchanged {
				hash = "server-hash"
			}
			fakeClient := &fakes.FakeCustomCtrlClient{}
			r := newStatefulSetTestReconciler(fakeClient)
			fakeClient.GetStub = func(_ context.Context, _ client.ObjectKey, obj client.Object) error {
				*obj.(*appsv1.StatefulSet) = *cached.DeepCopy()
				return nil
			}
			var applied *appsv1.StatefulSet
			fakeClient.UpdateStub = func(_ context.Context, obj client.Object, _ ...client.UpdateOption) error {
				sts := obj.(*appsv1.StatefulSet)
				// Mimic the API response while the read cache still contains the old object.
				sts.Generation = cached.Generation
				if !reflect.DeepEqual(sts.Spec, cached.Spec) {
					sts.Generation++
				}
				sts.Status = cached.Status
				sts.ResourceVersion = "2"
				applied = sts.DeepCopy()
				return nil
			}
			check := func(ready bool) {
				t.Helper()
				mgr := status.NewManager(fakeClient)
				if err := r.reconcileStatefulSet(ctx, server, mgr, tc.createOnly, hash, "controller-hash", ""); err != nil {
					t.Fatal(err)
				}
				if err := mgr.ApplyStatus(ctx, server, nil, func() *v1alpha1.ConditionalStatus { return &server.Status.ConditionalStatus }); err != nil {
					t.Fatal(err)
				}
				for _, typ := range []string{StatefulSetAvailable, v1alpha1.Ready} {
					cond := apimeta.FindStatusCondition(server.Status.Conditions, typ)
					wantStatus := metav1.ConditionFalse
					if ready {
						wantStatus = metav1.ConditionTrue
					}
					if cond == nil || cond.Status != wantStatus {
						t.Fatalf("%s = %+v, want %s", typ, cond, wantStatus)
					}
				}
				if !ready && apimeta.FindStatusCondition(server.Status.Conditions, v1alpha1.Ready).Reason != v1alpha1.ReasonInProgress {
					t.Fatal("a pending StatefulSet rollout must report progression")
				}
			}
			rollout := !tc.createOnly && !tc.metadataOnly && !tc.unchanged
			check(!rollout)
			if tc.createOnly || tc.unchanged {
				if fakeClient.UpdateCallCount() != 0 {
					t.Fatal("unexpected StatefulSet update")
				}
				return
			}
			if applied == nil || fakeClient.UpdateCallCount() != 1 {
				t.Fatal("expected exactly one StatefulSet update")
			}
			if rollout && fakeClient.GetCallCount() != 1 {
				t.Fatal("read the old cache again after applying a new StatefulSet generation")
			}
			// The cache catches up before the StatefulSet controller finishes the rollout.
			cached = applied.DeepCopy()
			check(!rollout)
			cached.Status.ObservedGeneration = cached.Generation
			check(true)
			if fakeClient.UpdateCallCount() != 1 {
				t.Fatal("status observation caused another StatefulSet update")
			}
		})
	}
}

func TestReconcileStatefulSetStalePodDeletion(t *testing.T) {
	ns := utils.GetOperatorNamespace()
	podResource := schema.GroupResource{Resource: "pods"}
	const serverHash = "server-hash"
	const controllerHash = "controller-hash"

	baseServer := func() *v1alpha1.SpireServer {
		return &v1alpha1.SpireServer{
			ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "test-uid"},
			Spec: v1alpha1.SpireServerSpec{
				Persistence: v1alpha1.Persistence{Size: "1Gi", AccessMode: "ReadWriteOnce"},
			},
		}
	}

	// Build existing STS from the same generator so needsUpdate returns false.
	baseSTS := func() *appsv1.StatefulSet {
		s := GenerateSpireServerStatefulSet(&baseServer().Spec, serverHash, controllerHash, "")
		s.UID = "sts-uid"
		s.ResourceVersion = "10"
		s.Generation = 1
		s.Status = appsv1.StatefulSetStatus{
			ObservedGeneration: 1,
			ReadyReplicas:      1, UpdatedReplicas: 1, Replicas: 1,
			CurrentRevision: "rev-A", UpdateRevision: "rev-A",
		}
		return s
	}

	basePod := func() *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "spire-server-0", Namespace: ns,
				UID: "pod-uid", ResourceVersion: "20",
				Labels: map[string]string{appsv1.ControllerRevisionHashLabelKey: "rev-A"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: appsv1.SchemeGroupVersion.String(), Kind: testStatefulSetKind,
					Name: "spire-server", UID: "sts-uid", Controller: ptr.To(true),
				}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{
					{Type: corev1.PodReady, Status: corev1.ConditionTrue},
				},
			},
		}
	}

	tests := []struct {
		name         string
		sts          func() *appsv1.StatefulSet
		pod          func() *corev1.Pod
		createOnly   bool
		expectDelete bool
		deleteErr    error
		podGetErr    error
		expectError  bool
		wantReason   string
	}{
		{
			name: "healthy current revision is not deleted",
			sts:  baseSTS,
			pod:  basePod,
		},
		{
			name: "revert: stale not-ready pod is deleted",
			sts:  baseSTS,
			pod: func() *corev1.Pod {
				p := basePod()
				p.Labels[appsv1.ControllerRevisionHashLabelKey] = "rev-B"
				p.Status.Phase = corev1.PodFailed
				p.Status.Conditions = nil
				return p
			},
			expectDelete: true,
		},
		{
			name: "third value: stale not-ready pod is deleted",
			sts: func() *appsv1.StatefulSet {
				s := baseSTS()
				s.Status.UpdateRevision = "rev-C"
				return s
			},
			pod: func() *corev1.Pod {
				p := basePod()
				p.Labels[appsv1.ControllerRevisionHashLabelKey] = "rev-B"
				p.Status.Conditions = []corev1.PodCondition{
					{Type: corev1.PodReady, Status: corev1.ConditionFalse},
				}
				return p
			},
			expectDelete: true,
		},
		{
			name: "normal rollout: ready pod on old revision not deleted",
			sts: func() *appsv1.StatefulSet {
				s := baseSTS()
				s.Status.UpdateRevision = "rev-B"
				s.Status.UpdatedReplicas = 0
				return s
			},
			pod:          basePod,
			expectDelete: false,
		},
		{
			name: "correct revision but not ready: not deleted",
			sts:  baseSTS,
			pod: func() *corev1.Pod {
				p := basePod()
				p.Status.Conditions = []corev1.PodCondition{
					{Type: corev1.PodReady, Status: corev1.ConditionFalse},
				}
				return p
			},
			expectDelete: false,
		},
		{
			name: "createOnlyMode skips stale pod check",
			sts:  baseSTS,
			pod: func() *corev1.Pod {
				p := basePod()
				p.Labels[appsv1.ControllerRevisionHashLabelKey] = "rev-B"
				p.Status.Phase = corev1.PodFailed
				p.Status.Conditions = nil
				return p
			},
			createOnly:   true,
			expectDelete: false,
		},
		{
			name: "pod already terminating: not re-deleted",
			sts:  baseSTS,
			pod: func() *corev1.Pod {
				p := basePod()
				p.Labels[appsv1.ControllerRevisionHashLabelKey] = "rev-B"
				p.Status.Phase = corev1.PodFailed
				p.Status.Conditions = nil
				now := metav1.Now()
				p.DeletionTimestamp = &now
				return p
			},
			expectDelete: false,
		},
		{
			name: "delete failure returns error",
			sts:  baseSTS,
			pod: func() *corev1.Pod {
				p := basePod()
				p.Labels[appsv1.ControllerRevisionHashLabelKey] = "rev-B"
				p.Status.Phase = corev1.PodFailed
				p.Status.Conditions = nil
				return p
			},
			deleteErr:    errors.New("API server unreachable"),
			expectDelete: true,
			expectError:  true,
			wantReason:   "SpireServerPodRecoveryFailed",
		},
		{
			name:        "pod get error returns error",
			sts:         baseSTS,
			pod:         basePod,
			podGetErr:   errors.New("connection refused"),
			expectError: true,
			wantReason:  "SpireServerPodGetFailed",
		},
		{
			name: "unobserved revision does not delete a new Pending pod",
			sts: func() *appsv1.StatefulSet {
				s := baseSTS()
				s.Generation++
				return s
			},
			pod: func() *corev1.Pod {
				p := basePod()
				p.Labels[appsv1.ControllerRevisionHashLabelKey] = "rev-B"
				p.Status.Phase = corev1.PodPending
				return p
			},
		},
		{
			name: "foreign controller pod is not deleted",
			sts:  baseSTS,
			pod: func() *corev1.Pod {
				p := basePod()
				p.OwnerReferences[0].UID = "other-sts"
				p.Labels[appsv1.ControllerRevisionHashLabelKey] = "rev-B"
				p.Status.Phase = corev1.PodPending
				return p
			},
		},
		{
			name: "pod without an owner is not deleted",
			sts:  baseSTS,
			pod: func() *corev1.Pod {
				p := basePod()
				p.OwnerReferences = nil
				p.Labels[appsv1.ControllerRevisionHashLabelKey] = "rev-B"
				p.Status.Phase = corev1.PodPending
				return p
			},
		},
		{
			name:      "pod missing from cache is not deleted",
			sts:       baseSTS,
			pod:       basePod,
			podGetErr: kerrors.NewNotFound(podResource, "spire-server-0"),
		},
		{
			name: "pod already deleted is not an API error",
			sts:  baseSTS,
			pod: func() *corev1.Pod {
				p := basePod()
				p.Labels[appsv1.ControllerRevisionHashLabelKey] = "rev-B"
				p.Status.Phase = corev1.PodPending
				return p
			},
			deleteErr:    kerrors.NewNotFound(podResource, "spire-server-0"),
			expectDelete: true,
		},
		{
			name: "delete precondition conflict reports failure",
			sts:  baseSTS,
			pod: func() *corev1.Pod {
				p := basePod()
				p.Labels[appsv1.ControllerRevisionHashLabelKey] = "rev-B"
				p.Status.Phase = corev1.PodPending
				return p
			},
			deleteErr:    kerrors.NewConflict(podResource, "spire-server-0", errors.New("pod changed")),
			expectDelete: true,
			expectError:  true,
			wantReason:   "SpireServerPodRecoveryFailed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := &fakes.FakeCustomCtrlClient{}
			reconciler := newStatefulSetTestReconciler(fakeClient)

			sts := tt.sts()
			pod := tt.pod()

			fakeClient.GetStub = func(_ context.Context, key client.ObjectKey, obj client.Object) error {
				switch o := obj.(type) {
				case *appsv1.StatefulSet:
					*o = *sts.DeepCopy()
				case *corev1.Pod:
					if tt.podGetErr != nil {
						return tt.podGetErr
					}
					*o = *pod.DeepCopy()
				}
				return nil
			}
			fakeClient.DeleteReturns(tt.deleteErr)

			server := baseServer()
			statusMgr := status.NewManager(fakeClient)
			err := reconciler.reconcileStatefulSet(
				context.Background(), server, statusMgr,
				tt.createOnly, serverHash, controllerHash, "")

			if tt.expectError && err == nil {
				t.Fatal("expected error but got none")
			}
			if !tt.expectError && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.expectDelete || tt.expectError {
				if err := statusMgr.ApplyStatus(context.Background(), server, nil, func() *v1alpha1.ConditionalStatus {
					return &server.Status.ConditionalStatus
				}); err != nil {
					t.Fatal(err)
				}
				for _, conditionType := range []string{StatefulSetAvailable, v1alpha1.Ready} {
					condition := apimeta.FindStatusCondition(server.Status.Conditions, conditionType)
					if condition == nil || condition.Status != metav1.ConditionFalse {
						t.Fatalf("%s = %+v, want False", conditionType, condition)
					}
				}
				wantReason := "StatefulSetNotReady"
				if tt.wantReason != "" {
					wantReason = tt.wantReason
				}
				if condition := apimeta.FindStatusCondition(server.Status.Conditions, StatefulSetAvailable); condition.Reason != wantReason {
					t.Fatalf("StatefulSetAvailable reason = %s, want %s", condition.Reason, wantReason)
				}
			}
			if tt.expectDelete && fakeClient.DeleteCallCount() != 1 {
				t.Fatalf("expected Delete called once, got %d", fakeClient.DeleteCallCount())
			}
			if !tt.expectDelete && fakeClient.DeleteCallCount() != 0 {
				t.Fatalf("expected Delete not called, got %d", fakeClient.DeleteCallCount())
			}
			if tt.expectDelete && fakeClient.DeleteCallCount() == 1 {
				_, deleted, opts := fakeClient.DeleteArgsForCall(0)
				if p, ok := deleted.(*corev1.Pod); !ok || p.Name != "spire-server-0" {
					t.Fatalf("deleted wrong object: %T %s", deleted, deleted.GetName())
				}
				preconditions := (&client.DeleteOptions{}).ApplyOptions(opts).Preconditions
				if preconditions == nil || preconditions.UID == nil || *preconditions.UID != pod.UID ||
					preconditions.ResourceVersion == nil || *preconditions.ResourceVersion != pod.ResourceVersion {
					t.Fatalf("delete does not protect the inspected pod: %+v", preconditions)
				}
			}
		})
	}
}

func TestIsPodReady(t *testing.T) {
	tests := []struct {
		name  string
		pod   corev1.Pod
		ready bool
	}{
		{
			name: "running and ready",
			pod: corev1.Pod{Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			}},
			ready: true,
		},
		{
			name: "running but not ready",
			pod: corev1.Pod{Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}},
			}},
		},
		{
			name: "pending phase",
			pod:  corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodPending}},
		},
		{
			name: "failed phase",
			pod:  corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodFailed}},
		},
		{
			name: "running with no conditions",
			pod:  corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodRunning}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isPodReady(&tt.pod); got != tt.ready {
				t.Errorf("isPodReady() = %v, want %v", got, tt.ready)
			}
		})
	}
}

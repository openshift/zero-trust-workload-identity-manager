/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package operand

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	reconcilers "reconciler.io/runtime/reconcilers"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
)

// HarmonizeService copies the Kubernetes-managed Service fields onto the
// desired resource before comparison and update, and normalizes unset port
// protocols to TCP.
func HarmonizeService(existing, desired *corev1.Service) {
	desired.Spec.ClusterIP = existing.Spec.ClusterIP
	desired.Spec.ClusterIPs = existing.Spec.ClusterIPs
	desired.Spec.IPFamilies = existing.Spec.IPFamilies
	desired.Spec.IPFamilyPolicy = existing.Spec.IPFamilyPolicy
	desired.Spec.InternalTrafficPolicy = existing.Spec.InternalTrafficPolicy
	desired.Spec.SessionAffinity = existing.Spec.SessionAffinity
	if existing.Spec.HealthCheckNodePort != 0 {
		desired.Spec.HealthCheckNodePort = existing.Spec.HealthCheckNodePort
	}

	// Normalize ports - set default protocol to TCP if not specified
	for i := range desired.Spec.Ports {
		if desired.Spec.Ports[i].Protocol == "" {
			desired.Spec.Ports[i].Protocol = corev1.ProtocolTCP
		}
	}
}

// ConfigMapNeedsUpdate compares a ConfigMap's data for the given key and its
// labels, matching the inline comparison of the original controllers.
func ConfigMapNeedsUpdate(key string) func(context.Context, client.Object, *corev1.ConfigMap, *corev1.ConfigMap) bool {
	return func(_ context.Context, _ client.Object, existing, desired *corev1.ConfigMap) bool {
		return existing.Data[key] != desired.Data[key] ||
			!equality.Semantic.DeepEqual(existing.Labels, desired.Labels)
	}
}

// ConfigMapDataHashNeedsUpdate compares a ConfigMap's data by map hash and
// its labels, matching the inline comparison of the original OIDC
// controller.
func ConfigMapDataHashNeedsUpdate() func(context.Context, client.Object, *corev1.ConfigMap, *corev1.ConfigMap) bool {
	return func(_ context.Context, _ client.Object, existing, desired *corev1.ConfigMap) bool {
		return utils.GenerateMapHash(existing.Data) != utils.GenerateMapHash(desired.Data) ||
			!equality.Semantic.DeepEqual(existing.Labels, desired.Labels)
	}
}

// ReflectNetworkPolicies records the applied NetworkPolicies on the operand
// status, refreshing the lastApplied timestamps of created or updated
// policies and dropping entries of deleted ones. state is the management
// state to record, capacity the maximum number of policies and prior the
// previously recorded status (may be nil). The new status is returned.
func ReflectNetworkPolicies(ctx context.Context, prior *v1alpha1.NetworkPolicyStatus, result reconcilers.ChildSetResult[*networkingv1.NetworkPolicy], manager string, state v1alpha1.NetworkPolicyManagementState, capacity int) *v1alpha1.NetworkPolicyStatus {
	applied := utils.BaselineNetworkPolicyLastApplied(prior, capacity)

	present := make(map[string]bool, len(result.Children))
	for _, r := range result.Children {
		if r.Child == nil {
			continue // deleted
		}
		present[r.Child.GetName()] = true
		if outcome := RetrieveOutcome(ctx, manager, r.Child.GetName()); outcome.Created || outcome.Updated {
			applied = utils.RecordNetworkPolicyApplied(applied, r.Child.GetName(), metav1.Now(), true)
		} else {
			applied = utils.RecordNetworkPolicyApplied(applied, r.Child.GetName(), r.Child.CreationTimestamp, false)
		}
	}

	// drop entries of policies that no longer exist
	filtered := make([]v1alpha1.AppliedNetworkPolicy, 0, len(applied))
	for _, policy := range applied {
		if present[policy.Name] {
			filtered = append(filtered, policy)
		}
	}

	return utils.NetworkPolicyStatusWith(state, filtered)
}

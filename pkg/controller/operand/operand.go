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

// Package operand provides reconciler.io/runtime building blocks that manage
// the resources owned by the ZTWIM operand controllers. The object manager
// preserves the create/update semantics of the original per-resource
// reconcile functions:
//
//   - create the desired resource when it does not exist, mapping an
//     AlreadyExists error to a resource conflict
//   - skip updates entirely in create-only mode (unless AlwaysUpdate)
//   - skip updates when the existing resource already matches the desired
//     state (after Harmonize copied server-managed fields onto it)
//   - update with the existing resource version otherwise
//
// The outcome is recorded as a status condition on the per-reconcile status
// manager stashed on the context, and as an Outcome retrievable from the
// context for status bookkeeping like the NetworkPolicy lastApplied tracking.
package operand

import (
	"context"
	"fmt"
	"reflect"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"

	reconcilers "reconciler.io/runtime/reconcilers"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/status"
	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
)

// ObjectManager manages a single operand resource for a reconciled parent,
// mirroring the create/update semantics of the original per-resource
// reconcile functions. It implements reconcilers.ObjectManager. Instances
// are created once, when the reconciler tree is composed.
type ObjectManager[T client.Object] struct {
	// Name used to identify this manager and to key recorded outcomes.
	Name string

	// ConditionType is the operand status condition that records the outcome.
	ConditionType string

	// Describe names the resource kind in condition messages. Defaults to
	// Name.
	Describe string

	// SuccessMessage is the message of the success condition.
	SuccessMessage string

	// NeedsUpdate compares the existing resource with the (harmonized)
	// desired resource, given the reconciled parent. Defaults to
	// utils.ResourceNeedsUpdate.
	NeedsUpdate func(ctx context.Context, parent client.Object, existing, desired T) bool

	// Harmonize copies server-managed or immutable fields from the existing
	// resource onto the desired resource before comparison and update, for
	// example the cluster IP of a Service.
	Harmonize func(existing, desired T)

	// AlwaysUpdate bypasses the create-only mode check for this resource.
	AlwaysUpdate bool

	// NeverUpdate disables updates entirely; the resource is only created
	// when missing.
	NeverUpdate bool

	// IgnoreAlreadyExists treats an AlreadyExists error on create as success.
	IgnoreAlreadyExists bool
}

var _ reconcilers.ObjectManager[client.Object] = (*ObjectManager[client.Object])(nil)

// SetupWithManager initializes the manager. No watches are registered; the
// controllers watch managed resources with component label predicates.
func (m *ObjectManager[T]) SetupWithManager(ctx context.Context, mgr reconcilers.Manager, bldr *builder.Builder) error {
	return nil
}

// Manage synchronizes the desired operand resource to the API server:
// creating it when missing, updating it when drifted and deleting it when no
// longer desired. The outcome is recorded on the stashed status manager and
// retrievable via RetrieveOutcome.
func (m *ObjectManager[T]) Manage(ctx context.Context, resource client.Object, actual, desired T) (T, error) {
	var nilT T

	c := reconcilers.RetrieveConfigOrDie(ctx)
	statusMgr := status.RetrieveManager(ctx)

	exists := !isNil(actual) && !actual.GetCreationTimestamp().Time.IsZero()

	// delete the resource when no longer needed
	if isNil(desired) {
		if !exists || actual.GetDeletionTimestamp() != nil {
			return nilT, nil
		}
		if utils.IsInCreateOnlyMode() && !m.AlwaysUpdate {
			return nilT, nil
		}
		if err := c.Delete(ctx, actual); err != nil && !kerrors.IsNotFound(err) {
			m.addFailure(statusMgr, v1alpha1.ReasonFailed,
				fmt.Sprintf("Failed to delete %s: %v", m.describe(), err))
			return nilT, err
		}
		StashOutcome(ctx, m.Name, actual.GetName(), Outcome{Deleted: true})
		return nilT, nil
	}

	// create the resource when it does not exist
	if !exists {
		if err := c.Create(ctx, desired); err != nil {
			if m.IgnoreAlreadyExists && kerrors.IsAlreadyExists(err) {
				return desired, nil
			}
			if kerrors.IsAlreadyExists(err) {
				conflictErr := utils.ResourceConflictError(desired.GetNamespace(), desired.GetName())
				m.addFailure(statusMgr, "ResourceConflict", conflictErr.Error())
				return nilT, conflictErr
			}
			m.addFailure(statusMgr, v1alpha1.ReasonFailed,
				fmt.Sprintf("Failed to create %s: %v", m.describe(), err))
			return nilT, err
		}
		m.addSuccess(statusMgr)
		StashOutcome(ctx, m.Name, desired.GetName(), Outcome{Created: true})
		return desired, nil
	}

	// overwrite fields that are managed by the API server
	if m.Harmonize != nil {
		m.Harmonize(actual, desired)
	}

	// skip updates in create-only mode
	if utils.IsInCreateOnlyMode() && !m.AlwaysUpdate {
		m.addSuccess(statusMgr)
		return actual, nil
	}

	needsUpdate := m.NeedsUpdate
	if needsUpdate == nil {
		needsUpdate = func(ctx context.Context, parent client.Object, existing, desired T) bool {
			return utils.ResourceNeedsUpdate(existing, desired)
		}
	}

	// skip updates when the resource is in sync
	if m.NeverUpdate || !needsUpdate(ctx, resource, actual, desired) {
		m.addSuccess(statusMgr)
		return actual, nil
	}

	// update the resource
	desired.SetResourceVersion(actual.GetResourceVersion())
	if err := c.Update(ctx, desired); err != nil {
		m.addFailure(statusMgr, v1alpha1.ReasonFailed,
			fmt.Sprintf("Failed to update %s: %v", m.describe(), err))
		return nilT, err
	}
	m.addSuccess(statusMgr)
	StashOutcome(ctx, m.Name, desired.GetName(), Outcome{Updated: true})
	return desired, nil
}

func (m *ObjectManager[T]) describe() string {
	if m.Describe != "" {
		return m.Describe
	}
	return m.Name
}

func (m *ObjectManager[T]) addSuccess(statusMgr *status.Manager) {
	if statusMgr == nil || m.ConditionType == "" {
		return
	}
	message := m.SuccessMessage
	if message == "" {
		message = m.describe() + " reconciled"
	}
	statusMgr.AddCondition(m.ConditionType, v1alpha1.ReasonReady, message, metav1.ConditionTrue)
}

func (m *ObjectManager[T]) addFailure(statusMgr *status.Manager, reason, message string) {
	if statusMgr == nil || m.ConditionType == "" {
		return
	}
	statusMgr.AddCondition(m.ConditionType, reason, message, metav1.ConditionFalse)
}

func isNil[T client.Object](obj T) bool {
	v := reflect.ValueOf(obj)
	return !v.IsValid() || (v.Kind() == reflect.Ptr && v.IsNil())
}

// Outcome records what an ObjectManager did to a child during the current
// reconciliation.
type Outcome struct {
	Created bool
	Updated bool
	Deleted bool
}

type outcomesKey struct{}

// InitOutcomes attaches the outcome map to the context so ObjectManagers can
// record what they did to each child during the current reconciliation.
// RetrieveOutcome reads the recorded outcomes.
func InitOutcomes(ctx context.Context) context.Context {
	return context.WithValue(ctx, outcomesKey{}, map[string]Outcome{})
}

// StashOutcome records the outcome of managing a child, keyed by manager name
// and child name. InitOutcomes must have attached the outcome map to the
// context before the first call.
func StashOutcome(ctx context.Context, manager, child string, outcome Outcome) {
	outcomes, ok := ctx.Value(outcomesKey{}).(map[string]Outcome)
	if !ok {
		return
	}
	outcomes[manager+"/"+child] = outcome
}

// RetrieveOutcome returns the outcome recorded for the given manager and
// child during the current reconciliation.
func RetrieveOutcome(ctx context.Context, manager, child string) Outcome {
	outcomes, ok := ctx.Value(outcomesKey{}).(map[string]Outcome)
	if !ok {
		return Outcome{}
	}
	return outcomes[manager+"/"+child]
}

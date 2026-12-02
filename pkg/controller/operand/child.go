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

	"sigs.k8s.io/controller-runtime/pkg/client"

	reconcilers "reconciler.io/runtime/reconcilers"

	"github.com/openshift/zero-trust-workload-identity-manager/pkg/controller/utils"
)

// ChildSpec describes a single operand resource managed for a parent CR,
// collapsing the per-resource reconcile functions of the original
// controllers into a desired-state declaration.
type ChildSpec[T, CT client.Object] struct {
	// Name identifies the sub-reconciler and keys recorded outcomes.
	Name string

	// ConditionType is the operand status condition that records the outcome.
	ConditionType string

	// Describe names the resource kind in condition messages. Defaults to
	// Name.
	Describe string

	// SuccessMessage is the message of the success condition.
	SuccessMessage string

	// Desired returns the desired child resource. Returning nil with
	// reconcilers.OnlyReconcileChildStatus observes the existing child
	// without creating, updating or deleting it.
	Desired func(ctx context.Context, resource T) (CT, error)

	// NeedsUpdate compares the existing resource with the (harmonized)
	// desired resource, given the reconciled parent. Defaults to
	// utils.ResourceNeedsUpdate.
	NeedsUpdate func(ctx context.Context, parent client.Object, existing, desired CT) bool

	// Harmonize copies server-managed or immutable fields from the existing
	// resource onto the desired resource before comparison and update.
	Harmonize func(existing, desired CT)

	// AlwaysUpdate bypasses the create-only mode check for this resource.
	AlwaysUpdate bool

	// NeverUpdate disables updates entirely; the resource is only created
	// when missing.
	NeverUpdate bool

	// IgnoreAlreadyExists treats an AlreadyExists error on create as success.
	IgnoreAlreadyExists bool

	// SkipOwnerReference finds and manages the child by OurChild instead of
	// an owner reference, and does not adopt the child on create. Required
	// for resources the operator deliberately does not own, like Routes.
	SkipOwnerReference bool

	// Reflect optionally reflects additional status from the child (for
	// example workload health) after the outcome condition was recorded.
	Reflect func(ctx context.Context, resource T, child CT, err error)

	// ListOptions overrides how potential children are listed. Defaults to
	// the reconciled resource's namespace.
	ListOptions func(ctx context.Context, resource T) []client.ListOption

	// OurChild distinguishes children of this reconciler from other children
	// of the same type owned by the reconciled resource. Defaults to all.
	OurChild func(resource T, child CT) bool
}

// Child returns a reconcilers.ChildReconciler for the single operand
// resource described by spec.
func Child[T client.Object, CT client.Object, CLT client.ObjectList](
	childType CT, listType CLT, spec *ChildSpec[T, CT],
) reconcilers.SubReconciler[T] {
	return &reconcilers.ChildReconciler[T, CT, CLT]{
		Name:               spec.Name,
		ChildType:          childType,
		ChildListType:      listType,
		SkipOwnerReference: spec.SkipOwnerReference,
		DesiredChild:       spec.Desired,
		ChildObjectManager: spec.objectManager(),
		ReflectChildStatusOnParent: func(ctx context.Context, resource T, child CT, err error) {
			if spec.Reflect != nil {
				spec.Reflect(ctx, resource, child, err)
			}
		},
		ListOptions: spec.ListOptions,
		OurChild:    spec.OurChild,
	}
}

func (spec *ChildSpec[T, CT]) objectManager() *ObjectManager[CT] {
	return &ObjectManager[CT]{
		Name:                spec.Name,
		ConditionType:       spec.ConditionType,
		Describe:            spec.Describe,
		SuccessMessage:      spec.SuccessMessage,
		NeedsUpdate:         spec.NeedsUpdate,
		Harmonize:           spec.Harmonize,
		AlwaysUpdate:        spec.AlwaysUpdate,
		NeverUpdate:         spec.NeverUpdate,
		IgnoreAlreadyExists: spec.IgnoreAlreadyExists,
	}
}

// ChildSetSpec describes a set of operand resources of one kind managed for
// a parent CR. Children present in the cluster but absent from the desired
// set are deleted.
type ChildSetSpec[T, CT client.Object] struct {
	// Name identifies the sub-reconciler and keys recorded outcomes.
	Name string

	// ConditionType is the operand status condition that records the outcome.
	ConditionType string

	// Describe names the resource kind in condition messages. Defaults to
	// Name.
	Describe string

	// SuccessMessage is the message of the success condition.
	SuccessMessage string

	// DesiredChildren returns the desired set of children, or
	// reconcilers.OnlyReconcileChildStatus to observe the existing children
	// without managing them.
	DesiredChildren func(ctx context.Context, resource T) ([]CT, error)

	// IdentifyChild returns the stable identity (usually the name) used to
	// correlate desired and actual children.
	IdentifyChild func(child CT) string

	// NeedsUpdate compares an existing resource with the (harmonized)
	// desired resource, given the reconciled parent. Defaults to
	// utils.ResourceNeedsUpdate.
	NeedsUpdate func(ctx context.Context, parent client.Object, existing, desired CT) bool

	// Harmonize copies server-managed or immutable fields from the existing
	// resource onto the desired resource before comparison and update.
	Harmonize func(existing, desired CT)

	// AlwaysUpdate bypasses the create-only mode check for these resources.
	AlwaysUpdate bool

	// IgnoreAlreadyExists treats an AlreadyExists error on create as success.
	IgnoreAlreadyExists bool

	// ReflectSet reflects the child set results on the parent after the
	// outcome conditions were recorded.
	ReflectSet func(ctx context.Context, resource T, result reconcilers.ChildSetResult[CT])

	// ListOptions overrides how potential children are listed. Defaults to
	// the reconciled resource's namespace.
	ListOptions func(ctx context.Context, resource T) []client.ListOption

	// OurChild distinguishes children of this reconciler from other children
	// of the same type owned by the reconciled resource. Defaults to all.
	OurChild func(resource T, child CT) bool
}

// ChildSet returns a reconcilers.ChildSetReconciler for the set of operand
// resources described by spec.
func ChildSet[T client.Object, CT client.Object, CLT client.ObjectList](
	childType CT, listType CLT, spec *ChildSetSpec[T, CT],
) reconcilers.SubReconciler[T] {
	return &reconcilers.ChildSetReconciler[T, CT, CLT]{
		Name:               spec.Name,
		ChildType:          childType,
		ChildListType:      listType,
		DesiredChildren:    spec.DesiredChildren,
		IdentifyChild:      spec.IdentifyChild,
		ChildObjectManager: spec.objectManager(),
		ReflectChildrenStatusOnParent: func(ctx context.Context, resource T, result reconcilers.ChildSetResult[CT]) {
			if spec.ReflectSet != nil {
				spec.ReflectSet(ctx, resource, result)
			}
		},
		ListOptions: spec.ListOptions,
		OurChild:    spec.OurChild,
	}
}

func (spec *ChildSetSpec[T, CT]) objectManager() *ObjectManager[CT] {
	return &ObjectManager[CT]{
		Name:                spec.Name,
		ConditionType:       spec.ConditionType,
		Describe:            spec.Describe,
		SuccessMessage:      spec.SuccessMessage,
		NeedsUpdate:         spec.NeedsUpdate,
		Harmonize:           spec.Harmonize,
		AlwaysUpdate:        spec.AlwaysUpdate,
		IgnoreAlreadyExists: spec.IgnoreAlreadyExists,
	}
}

// InOperatorNamespace lists namespaced children in the operator namespace,
// for namespaced children of cluster-scoped operand CRs.
func InOperatorNamespace[T client.Object](_ context.Context, _ T) []client.ListOption {
	return []client.ListOption{client.InNamespace(utils.GetOperatorNamespace())}
}

// ByName matches children by name, for reconcilers that manage children not
// owned by the reconciled resource.
func ByName[T client.Object, CT client.Object](names ...string) func(resource T, child CT) bool {
	return func(resource T, child CT) bool {
		for _, name := range names {
			if child.GetName() == name {
				return true
			}
		}
		return false
	}
}

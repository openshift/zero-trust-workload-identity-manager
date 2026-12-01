package fakes

import (
	"context"
	"fmt"

	routev1 "github.com/openshift/api/route/v1"
	securityv1 "github.com/openshift/api/security/v1"
	spiffev1alpha1 "github.com/spiffe/spire-controller-manager/api/v1alpha1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"

	"sigs.k8s.io/controller-runtime/pkg/client"
	crfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/openshift/zero-trust-workload-identity-manager/api/v1alpha1"
)

// ClientAdapter exposes a FakeCustomCtrlClient as a client.Client so that a
// reconciler.io/runtime Config can fetch, list and mutate resources through
// the same stubbed calls as the rest of the controller under test. The
// remaining client surface (Scheme, RESTMapper, ...) is served by an embedded
// controller-runtime fake client.
type ClientAdapter struct {
	client.Client
	fake *FakeCustomCtrlClient
}

// NewClientAdapter wraps fake so it can be used as the client.Client of a
// composed reconciler.io/runtime reconciler in unit tests.
func NewClientAdapter(fake *FakeCustomCtrlClient) *ClientAdapter {
	scheme := runtime.NewScheme()
	utilruntime.Must(v1alpha1.AddToScheme(scheme))
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(securityv1.AddToScheme(scheme))
	utilruntime.Must(routev1.AddToScheme(scheme))
	utilruntime.Must(spiffev1alpha1.AddToScheme(scheme))
	return &ClientAdapter{
		Client: crfake.NewClientBuilder().WithScheme(scheme).Build(),
		fake:   fake,
	}
}

func (a *ClientAdapter) Get(ctx context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	return a.fake.Get(ctx, key, obj)
}

func (a *ClientAdapter) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return a.fake.List(ctx, list, opts...)
}

func (a *ClientAdapter) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	return a.fake.Create(ctx, obj, opts...)
}

func (a *ClientAdapter) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	return a.fake.Update(ctx, obj, opts...)
}

func (a *ClientAdapter) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	return a.fake.Delete(ctx, obj, opts...)
}

func (a *ClientAdapter) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	return a.fake.Patch(ctx, obj, patch, opts...)
}

// Status delegates to the fake's retrying status update, mirroring the
// status.Manager write path.
func (a *ClientAdapter) Status() client.StatusWriter {
	return &fakeStatusWriter{fake: a.fake}
}

// FailListOn stubs the fake's List to fail for the given list type, for
// injecting lookup errors into reconciler.io/runtime child reconcilers.
func FailListOn[T client.ObjectList](fake *FakeCustomCtrlClient, err error) {
	fake.ListStub = func(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
		if _, ok := list.(T); ok {
			return err
		}
		return nil
	}
}

type fakeStatusWriter struct {
	fake *FakeCustomCtrlClient
}

func (w *fakeStatusWriter) Create(ctx context.Context, obj client.Object, subResource client.Object, _ ...client.SubResourceCreateOption) error {
	return fmt.Errorf("subresource create is not supported by the fake status writer")
}

func (w *fakeStatusWriter) Update(ctx context.Context, obj client.Object, _ ...client.SubResourceUpdateOption) error {
	return w.fake.StatusUpdateWithRetry(ctx, obj)
}

func (w *fakeStatusWriter) Patch(ctx context.Context, obj client.Object, patch client.Patch, _ ...client.SubResourcePatchOption) error {
	return w.fake.StatusUpdate(ctx, obj)
}

func (w *fakeStatusWriter) Apply(ctx context.Context, obj runtime.ApplyConfiguration, _ ...client.SubResourceApplyOption) error {
	return fmt.Errorf("apply is not supported by the fake status writer")
}

package fronting

import (
	"context"
	"testing"

	"github.com/AviaryDevs/solovey-component-server-protection/service/durable"
	"github.com/AviaryDevs/solovey-component-server-protection/service/operations"
	componenthealth "github.com/AviaryDevs/solovey-host/componenthost/health"
	hostresources "github.com/AviaryDevs/solovey-host/componenthost/resources"
)

func TestMissingRecoveryBundleOwnerRejectsBeforeRollback(t *testing.T) {
	backend := BackendRecovery{Helper: struct{ Helper }{}, Manager: &operations.Manager{}, Storage: struct{ RecoveryArtifacts }{}, Health: func(context.Context, []hostresources.ProtectableResource) []componenthealth.Result {
		t.Fatal("called health before recovery admission")
		return nil
	}}
	if err := backend.AttemptRollback(t.Context(), durable.OperationLockModel{}); err == nil {
		t.Fatal("rollback admitted without recovery evidence owner")
	}
	if err := backend.CreateBundle(t.Context(), durable.OperationLockModel{}, "rollback_failed"); err == nil {
		t.Fatal("missing recovery bundle owner accepted")
	}
}

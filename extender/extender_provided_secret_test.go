package extender

import (
	"context"
	"testing"
)

func TestProvidedSecretsApplyWhenCallerPassesNone(t *testing.T) {
	t.Cleanup(func() { SetProvidedExtenderSecrets(nil) })
	SetProvidedExtenderSecrets([]string{"s3cret"})
	server := NewExtenderServer(context.Background(), nil, nil, nil, nil, DefaultExtenderSettings())
	t.Cleanup(server.Close)
	if len(server.allowedSecrets) != 1 || server.allowedSecrets[0] != "s3cret" {
		t.Fatalf("allowedSecrets = %v, want the provided secret", server.allowedSecrets)
	}
	explicit := NewExtenderServer(context.Background(), []string{}, nil, nil, nil, DefaultExtenderSettings())
	t.Cleanup(explicit.Close)
	if len(explicit.allowedSecrets) != 0 {
		t.Fatalf("explicit empty secret list was replaced: %v", explicit.allowedSecrets)
	}
	SetProvidedExtenderSecrets(nil)
	cleared := NewExtenderServer(context.Background(), nil, nil, nil, nil, DefaultExtenderSettings())
	t.Cleanup(cleared.Close)
	if len(cleared.allowedSecrets) != 0 {
		t.Fatalf("cleared secrets stayed: %v", cleared.allowedSecrets)
	}
}

package connect

import (
	"testing"
)

// TestApiMultiClientGeneratorRequiredSessionsUseTheRegularContract pins that a
// required client turns the companion reply off (so its session rides the
// regular contract a provider can verify) and that the caller's shared
// encryption settings are not changed.
func TestApiMultiClientGeneratorRequiredSessionsUseTheRegularContract(t *testing.T) {
	forEachIpVersion(t, func(t *testing.T, ipVersion int) {
		var windowEncryption *EncryptionSettings
		_, client, _, callCtx, callCancel, result, attempts := newGeneratorRegistrationFixtureWithSettings(t, ipVersion, nil, func(settings *ClientSettings) {
			windowEncryption = settings.EncryptionSettings
			settings.EncryptionSettings.Mode = EncryptionModeRequired
		})
		waitForGeneratedKeyRegistration(t, callCtx, result)
		nextClientKeyRegistrationAttempt(t, attempts).response <- `{"pack":"","error":null}`
		select {
		case got := <-result:
			if got.err != nil || got.client != client {
				t.Fatalf("required client setup = (%v, %v)", got.client, got.err)
			}
		case <-callCtx.Context.Done():
			t.Fatal(callCtx.Err())
		}

		if !windowEncryption.EncryptionControlUseCompanion {
			t.Fatal("the caller's encryption settings object was changed")
		}
		clientSettings := client.EncryptionSessionManager().Settings()
		if clientSettings == windowEncryption {
			t.Fatal("the client reused the caller's encryption settings instead of a copy")
		}
		if clientSettings.EncryptionControlUseCompanion {
			t.Fatal("a required client kept the companion reply")
		}
		if clientSettings.Mode != EncryptionModeRequired {
			t.Fatalf("client mode = %v, want required", clientSettings.Mode)
		}
		callCancel()
	})
}

// TestApiMultiClientGeneratorDefaultSessionsKeepTheCompanionReply pins the
// other half: only required clients change, so a default client keeps the
// companion reply and asks for no key registration.
func TestApiMultiClientGeneratorDefaultSessionsKeepTheCompanionReply(t *testing.T) {
	forEachIpVersion(t, func(t *testing.T, ipVersion int) {
		var windowSettings *ClientSettings
		_, client, _, callCtx, callCancel, result, _ := newGeneratorRegistrationFixtureWithSettings(t, ipVersion, nil, func(settings *ClientSettings) {
			windowSettings = settings
			settings.EncryptionSettings.Mode = EncryptionModeOff
		})
		select {
		case got := <-result:
			if got.err != nil || got.client != client {
				t.Fatalf("default client setup = (%v, %v)", got.client, got.err)
			}
		case <-callCtx.Context.Done():
			t.Fatal(callCtx.Err())
		}

		if clientSettings := client.EncryptionSessionManager().Settings(); !clientSettings.EncryptionControlUseCompanion {
			t.Fatal("a default client lost the companion reply")
		}
		if windowSettings.ClientKeyRegistrationRequired {
			t.Fatal("a default client asked for key registration")
		}
		callCancel()
	})
}

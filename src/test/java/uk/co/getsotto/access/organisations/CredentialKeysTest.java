package uk.co.getsotto.access.organisations;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.KeyGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.assertj.core.api.Assertions.*;

class CredentialKeysTest {
    @Test
    void restoredCredentialsRequireTheOriginalKeyTenantAndAttempt(@TempDir Path directory) throws Exception {
        var generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        String first = Base64.getEncoder().encodeToString(generator.generateKey().getEncoded());
        String second = Base64.getEncoder().encodeToString(generator.generateKey().getEncoded());
        Path ring = directory.resolve("keys");
        Files.writeString(ring, "current=one\none=" + first);
        var keys = new CredentialKeys(ring);
        UUID attempt = UUID.randomUUID();
        var sealed = keys.seal("issuer", "org", attempt, "secret");
        assertThat(keys.seal("issuer", "org", attempt, "secret").bytes()).isNotEqualTo(sealed.bytes());
        Files.writeString(ring, "current=two\ntwo=" + second + "\none=" + first);
        var rotated = new CredentialKeys(ring);
        assertThat(rotated.open("issuer", "org", attempt, sealed)).isEqualTo("secret");
        assertThat(rotated.seal("issuer", "org", attempt, "replacement").keyId()).isEqualTo("two");
        assertThatThrownBy(() -> rotated.open("other", "org", attempt, sealed)).isInstanceOf(CredentialKeys.KeyUnavailable.class);
        assertThatThrownBy(() -> rotated.open("issuer", "other", attempt, sealed)).isInstanceOf(CredentialKeys.KeyUnavailable.class);
        assertThatThrownBy(() -> rotated.open("issuer", "org", UUID.randomUUID(), sealed)).isInstanceOf(CredentialKeys.KeyUnavailable.class);
        Files.writeString(ring, "current=one\none=" + second);
        assertThatThrownBy(() -> new CredentialKeys(ring).open("issuer", "org", attempt, sealed)).isInstanceOf(CredentialKeys.KeyUnavailable.class);
        Files.delete(ring);
        assertThatThrownBy(() -> new CredentialKeys(ring)).isInstanceOf(java.io.IOException.class);
    }
}

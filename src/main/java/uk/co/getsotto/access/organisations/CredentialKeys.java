package uk.co.getsotto.access.organisations;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** A mounted keyring lets operators retain old decryption keys while rotating credentials. */
final class CredentialKeys {
    private final SecureRandom random = new SecureRandom();
    private final Map<String, SecretKeySpec> keys = new HashMap<>();
    private final String current;

    CredentialKeys(Path file) throws IOException {
        var config = new Properties();
        try (var reader = Files.newBufferedReader(file)) {
            config.load(reader);
        }
        current = (String) config.remove("current");
        for (String id : config.stringPropertyNames()) {
            if (!id.matches("[A-Za-z0-9_]{1,64}")) throw new IllegalArgumentException("Invalid credential key identifier");
            byte[] raw = Base64.getDecoder().decode(config.getProperty(id));
            if (raw.length != 32) throw new IllegalArgumentException("Credential keys must contain 32 bytes");
            keys.put(id, new SecretKeySpec(raw, "AES"));
            Arrays.fill(raw, (byte) 0);
        }
        if (!keys.containsKey(current)) throw new IllegalArgumentException("Current credential key missing");
    }

    record Sealed(String keyId, byte[] bytes) {}

    Sealed seal(String issuer, String org, UUID attempt, String token) {
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        byte[] encrypted = crypt(Cipher.ENCRYPT_MODE, current, nonce, issuer, org, attempt,
                token.getBytes(StandardCharsets.UTF_8));
        return new Sealed(current, ByteBuffer.allocate(nonce.length + encrypted.length).put(nonce).put(encrypted).array());
    }

    String open(String issuer, String org, UUID attempt, Sealed sealed) {
        byte[] value = sealed.bytes();
        if (value.length < 28) throw new KeyUnavailable();
        byte[] plaintext = crypt(Cipher.DECRYPT_MODE, sealed.keyId(), Arrays.copyOf(value, 12), issuer, org,
                attempt, Arrays.copyOfRange(value, 12, value.length));
        try {
            return new String(plaintext, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private byte[] crypt(int mode, String id, byte[] nonce, String issuer, String org, UUID attempt, byte[] data) {
        var key = keys.get(id);
        if (key == null) throw new KeyUnavailable();
        try {
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, key, new GCMParameterSpec(128, nonce));
            cipher.updateAAD(String.join("\n", "v1", issuer, org, attempt.toString(), id).getBytes(StandardCharsets.UTF_8));
            return cipher.doFinal(data);
        } catch (GeneralSecurityException failure) {
            throw new KeyUnavailable();
        } finally {
            Arrays.fill(data, (byte) 0);
        }
    }

    static final class KeyUnavailable extends RuntimeException {
        KeyUnavailable() { super("Organisation credential cannot be opened with the mounted keyring"); }
    }
}

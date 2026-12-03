package cm.lightway.authentication.modules.auth.security;

import cm.lightway.authentication.modules.auth.dto.LoginResponse;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
public class OneTimeLoginCodeStore {
    private static final long CODE_LIFETIME_SECONDS = 60;
    private final SecureRandom secureRandom = new SecureRandom();
    private final ConcurrentHashMap<String, Entry> codes = new ConcurrentHashMap<>();

    public String issue(LoginResponse response) {
        Instant now = Instant.now();
        codes.entrySet().removeIf(entry -> !entry.getValue().expiresAt().isAfter(now));
        byte[] randomCode = new byte[32];
        secureRandom.nextBytes(randomCode);
        String code = Base64.getUrlEncoder().withoutPadding().encodeToString(randomCode);
        codes.put(code, new Entry(response, now.plusSeconds(CODE_LIFETIME_SECONDS)));
        return code;
    }

    public LoginResponse consume(String code) {
        Entry entry = codes.remove(code);
        if (entry == null || !entry.expiresAt().isAfter(Instant.now())) {
            throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED,
                    "Le code de connexion Google est invalide ou expiré"
            );
        }
        return entry.response();
    }

    private record Entry(LoginResponse response, Instant expiresAt) {}
}

package cm.lightway.authentication.modules.auth.security;

import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.api.client.json.gson.GsonFactory;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class GoogleIdTokenVerifierService {
    private final GoogleIdTokenVerifier verifier;

    public GoogleIdTokenVerifierService(
            @Value("${app.auth.google-mobile-client-id}") String clientId) {
        verifier = new GoogleIdTokenVerifier.Builder(
                new NetHttpTransport(),
                GsonFactory.getDefaultInstance())
                .setAudience(List.of(clientId))
                .build();
    }

    public GoogleIdentity verify(String idToken) {
        GoogleIdToken verifiedToken;
        try {
            verifiedToken = verifier.verify(idToken);
        } catch (IllegalArgumentException exception) {
            throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED,
                    "Le jeton Google est invalide ou destiné à une autre application",
                    exception
            );
        } catch (IOException | GeneralSecurityException exception) {
            throw new ResponseStatusException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "La vérification Google est temporairement indisponible",
                    exception
            );
        }

        if (verifiedToken == null) {
            throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED,
                    "Le jeton Google est invalide ou destiné à une autre application"
            );
        }

        GoogleIdToken.Payload payload = verifiedToken.getPayload();
        Object picture = payload.get("picture");
        Object name = payload.get("name");
        return new GoogleIdentity(
                payload.getEmail(),
                Boolean.TRUE.equals(payload.getEmailVerified()),
                payload.getSubject(),
                name instanceof String value ? value : null,
                picture instanceof String value ? value : null
        );
    }

    public record GoogleIdentity(
            String email,
            boolean emailVerified,
            String subject,
            String name,
            String pictureUrl) {
    }
}

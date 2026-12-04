package cm.lightway.authentication.modules.auth.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class GoogleIdTokenVerifierServiceTest {
    @Test
    void rejectsMalformedIdTokensAsUnauthorized() {
        GoogleIdTokenVerifierService verifier =
                new GoogleIdTokenVerifierService("mobile-client-id");

        ResponseStatusException exception = assertThrows(
                ResponseStatusException.class,
                () -> verifier.verify("invalid-test-token")
        );

        assertEquals(HttpStatus.UNAUTHORIZED, exception.getStatusCode());
    }
}

package cm.lightway.authentication.modules.auth.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import cm.lightway.authentication.modules.auth.dto.LoginResponse;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

class OneTimeLoginCodeStoreTest {
    @Test
    void consumesAnIssuedCodeOnlyOnce() {
        OneTimeLoginCodeStore store = new OneTimeLoginCodeStore();
        LoginResponse expected = new LoginResponse(
                "admin@example.com",
                "access-token",
                900,
                false
        );

        String code = store.issue(expected);

        assertEquals(expected, store.consume(code));
        assertThrows(ResponseStatusException.class, () -> store.consume(code));
    }

    @Test
    void rejectsUnknownCodes() {
        OneTimeLoginCodeStore store = new OneTimeLoginCodeStore();

        assertThrows(
                ResponseStatusException.class,
                () -> store.consume("unknown-code")
        );
    }
}

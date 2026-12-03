package cm.lightway.authentication.modules.auth.security;

import static org.junit.jupiter.api.Assertions.assertEquals;

import cm.lightway.authentication.modules.users.entity.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

class JwtServiceTest {
    @Test
    void includesActiveRolesAndPermissionsInAccessToken() {
        String secret = "test-secret-with-more-than-thirty-two-characters";
        User user = new User();
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        ReflectionTestUtils.setField(user, "email", "admin@example.com");

        String token = new JwtService(secret, 900).generateAccessToken(
                user,
                List.of("ADMIN"),
                List.of("role:create", "user:assign_role")
        );
        Claims claims = Jwts.parser()
                .verifyWith(Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8)))
                .build()
                .parseSignedClaims(token)
                .getPayload();

        assertEquals(List.of("ADMIN"), claims.get("roles"));
        assertEquals(
                List.of("role:create", "user:assign_role"),
                claims.get("permissions")
        );
    }
}

package cm.lightway.authentication.modules.auth.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import cm.lightway.authentication.modules.auth.dto.LoginRequest;
import cm.lightway.authentication.modules.auth.security.JwtService;
import cm.lightway.authentication.modules.users.entity.User;
import cm.lightway.authentication.modules.users.entity.UserStatus;
import cm.lightway.authentication.modules.users.repository.UserRepository;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.server.ResponseStatusException;

class AuthServiceMobileLoginTest {
    private UserRepository userRepository;
    private PasswordEncoder passwordEncoder;
    private JwtService jwtService;
    private AuthService authService;
    private User user;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        passwordEncoder = mock(PasswordEncoder.class);
        jwtService = mock(JwtService.class);
        authService = new AuthService(userRepository, passwordEncoder, jwtService);

        user = new User();
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        user.setName("Mobile Driver");
        user.setEmail("driver@example.com");
        user.setPasswordHash("hashed-password");
        user.setStatus(UserStatus.ACTIVE);
        user.setMustChangePassword(false);

        when(userRepository.findByEmail("driver@example.com")).thenReturn(Optional.of(user));
        when(userRepository.findByEmailIgnoreCase("driver@example.com")).thenReturn(Optional.of(user));
        when(userRepository.save(user)).thenReturn(user);
        when(passwordEncoder.matches("correct-password", "hashed-password")).thenReturn(true);
        when(userRepository.findActiveRoleCodes(user.getId())).thenReturn(List.of("DRIVER"));
        when(userRepository.findActivePermissionCodes(user.getId())).thenReturn(List.of());
        when(jwtService.generateAccessToken(user, List.of("DRIVER"), List.of())).thenReturn("access-token");
    }

    @Test
    void returnsMobileProfileAndJwtForValidCredentials() {
        LoginRequest request = new LoginRequest();
        request.setEmail(" DRIVER@EXAMPLE.COM ");
        request.setPassword("correct-password");

        var response = authService.loginMobile(request);

        assertEquals("access-token", response.accessToken());
        assertEquals("Bearer", response.tokenType());
        assertEquals(900, response.expiresIn());
        assertEquals(user.getId(), response.user().id());
        assertEquals("driver@example.com", response.user().email());
        assertEquals("DRIVER", response.user().role());
    }

    @Test
    void rejectsAccountsThatMustChangeTheirTemporaryPassword() {
        user.setMustChangePassword(true);
        LoginRequest request = new LoginRequest();
        request.setEmail("driver@example.com");
        request.setPassword("correct-password");

        ResponseStatusException exception =
                assertThrows(ResponseStatusException.class, () -> authService.loginMobile(request));
        assertEquals(HttpStatus.FORBIDDEN, exception.getStatusCode());
        verify(userRepository, never()).findByEmailIgnoreCase("driver@example.com");
    }
}

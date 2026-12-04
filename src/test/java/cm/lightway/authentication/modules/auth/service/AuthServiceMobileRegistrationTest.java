package cm.lightway.authentication.modules.auth.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import cm.lightway.authentication.modules.auth.dto.MobileRegisterRequest;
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

class AuthServiceMobileRegistrationTest {
    private UserRepository userRepository;
    private PasswordEncoder passwordEncoder;
    private JwtService jwtService;
    private AuthService authService;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        passwordEncoder = mock(PasswordEncoder.class);
        jwtService = mock(JwtService.class);
        authService = new AuthService(userRepository, passwordEncoder, jwtService);

        when(userRepository.findByEmailIgnoreCase("new@example.com")).thenReturn(Optional.empty());
        when(passwordEncoder.encode("correct-password")).thenReturn("hashed-password");
        when(userRepository.saveAndFlush(any(User.class))).thenAnswer(invocation -> {
            User saved = invocation.getArgument(0);
            ReflectionTestUtils.setField(saved, "id", UUID.randomUUID());
            return saved;
        });
        when(userRepository.assignRole(any(UUID.class), eq("DRIVER"))).thenReturn(1);
        when(userRepository.save(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(userRepository.findActiveRoleCodes(any(UUID.class))).thenReturn(List.of("DRIVER"));
        when(userRepository.findActivePermissionCodes(any(UUID.class))).thenReturn(List.of());
        when(jwtService.generateAccessToken(any(User.class), eq(List.of("DRIVER")), eq(List.of())))
                .thenReturn("access-token");
    }

    @Test
    void createsDriverAccountAndReturnsMobileSession() {
        MobileRegisterRequest request = new MobileRegisterRequest();
        request.setEmail("NEW@example.com");
        request.setPassword("correct-password");

        var response = authService.registerMobile(request);

        assertEquals("access-token", response.accessToken());
        assertEquals("new@example.com", response.user().email());
        assertEquals("new", response.user().name());
        assertEquals("DRIVER", response.user().role());
        assertFalse(response.user().profileCompleted());
        assertFalse(response.user().consentGiven());
        verify(passwordEncoder).encode("correct-password");
        verify(userRepository).assignRole(any(UUID.class), eq("DRIVER"));
    }

    @Test
    void refusesToCreateAnAccountForAnExistingEmail() {
        when(userRepository.findByEmailIgnoreCase("new@example.com"))
                .thenReturn(Optional.of(new User()));
        MobileRegisterRequest request = new MobileRegisterRequest();
        request.setEmail("new@example.com");
        request.setPassword("correct-password");

        ResponseStatusException exception =
                assertThrows(ResponseStatusException.class, () -> authService.registerMobile(request));

        assertEquals(HttpStatus.CONFLICT, exception.getStatusCode());
        verify(userRepository, never()).saveAndFlush(any(User.class));
    }

    @Test
    void rejectsPasswordsLongerThanBcryptByteLimit() {
        MobileRegisterRequest request = new MobileRegisterRequest();
        request.setEmail("new@example.com");
        request.setPassword("é".repeat(37));

        ResponseStatusException exception =
                assertThrows(ResponseStatusException.class, () -> authService.registerMobile(request));

        assertEquals(HttpStatus.BAD_REQUEST, exception.getStatusCode());
        verify(passwordEncoder, never()).encode(anyString());
    }
}

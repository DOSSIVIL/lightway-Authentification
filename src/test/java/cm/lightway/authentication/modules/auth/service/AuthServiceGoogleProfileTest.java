package cm.lightway.authentication.modules.auth.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import cm.lightway.authentication.modules.auth.security.JwtService;
import cm.lightway.authentication.modules.auth.security.GoogleIdTokenVerifierService.GoogleIdentity;
import cm.lightway.authentication.modules.users.entity.User;
import cm.lightway.authentication.modules.users.entity.UserStatus;
import cm.lightway.authentication.modules.users.repository.UserRepository;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.server.ResponseStatusException;

class AuthServiceGoogleProfileTest {
    private UserRepository userRepository;
    private AuthService authService;
    private User user;
    private PasswordEncoder passwordEncoder;
    private JwtService jwtService;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        passwordEncoder = mock(PasswordEncoder.class);
        jwtService = mock(JwtService.class);
        authService = new AuthService(userRepository, passwordEncoder, jwtService);

        user = new User();
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        ReflectionTestUtils.setField(user, "email", "admin@example.com");
        user.setStatus(UserStatus.ACTIVE);
        user.setMustChangePassword(false);

        when(userRepository.findByEmail("admin@example.com"))
                .thenReturn(Optional.of(user));
        when(userRepository.save(user)).thenReturn(user);
        when(userRepository.findActiveRoleCodes(user.getId()))
                .thenReturn(List.of("ADMIN"));
        when(userRepository.findActivePermissionCodes(user.getId()))
                .thenReturn(List.of("user:read"));
        when(jwtService.generateAccessToken(
                user,
                List.of("ADMIN"),
                List.of("user:read")
        )).thenReturn("access-token");
    }

    @Test
    void storesTheGoogleProfileUrlWithoutDownloadingIt() {
        String pictureUrl = "https://lh3.googleusercontent.com/a/profile";

        authService.loginWithGoogle("admin@example.com", true, pictureUrl);

        assertEquals(pictureUrl, user.getAvatarUrl());
    }

    @Test
    void ignoresNonGooglePictureUrls() {
        authService.loginWithGoogle(
                "admin@example.com",
                true,
                "http://127.0.0.1/internal-image"
        );

        assertNull(user.getAvatarUrl());
    }

    @Test
    void createsFirstMobileGoogleAccountWithDriverRole() {
        when(userRepository.findByEmail("driver@example.com")).thenReturn(Optional.empty());
        when(passwordEncoder.encode(any(String.class))).thenReturn("hashed-random-password");
        when(userRepository.saveAndFlush(any(User.class)))
                .thenAnswer(invocation -> {
                    User created = invocation.getArgument(0);
                    ReflectionTestUtils.setField(created, "id", UUID.randomUUID());
                    return created;
                });
        when(userRepository.assignRole(
                any(UUID.class),
                eq("DRIVER")
        )).thenReturn(1);
        when(userRepository.findActiveRoleCodes(any(UUID.class)))
                .thenReturn(List.of("DRIVER"));
        when(userRepository.findActivePermissionCodes(any(UUID.class)))
                .thenReturn(List.of());
        when(jwtService.generateAccessToken(
                any(User.class),
                eq(List.of("DRIVER")),
                eq(List.of())
        )).thenReturn("mobile-access-token");

        var response = authService.loginOrRegisterMobileGoogle(
                new GoogleIdentity(
                        "driver@example.com",
                        true,
                        "google-subject",
                        "Mobile Driver",
                        null
                )
        );

        assertEquals("mobile-access-token", response.accessToken());
        assertEquals("driver@example.com", response.user().email());
        assertEquals("DRIVER", response.user().role());
        assertFalse(response.user().profileCompleted());
        assertFalse(response.user().consentGiven());
        verify(userRepository).assignRole(
                any(UUID.class),
                eq("DRIVER")
        );
    }

    @Test
    void doesNotRegisterAnUnverifiedGoogleEmail() {
        org.junit.jupiter.api.Assertions.assertThrows(
                ResponseStatusException.class,
                () -> authService.loginOrRegisterMobileGoogle(
                        new GoogleIdentity(
                                "unverified@example.com",
                                false,
                                "google-subject",
                                "Unverified",
                                null
                        )
                )
        );
        verify(userRepository, never()).saveAndFlush(any(User.class));
    }
}

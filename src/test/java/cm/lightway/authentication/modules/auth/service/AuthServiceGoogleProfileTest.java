package cm.lightway.authentication.modules.auth.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import cm.lightway.authentication.modules.auth.security.JwtService;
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

class AuthServiceGoogleProfileTest {
    private UserRepository userRepository;
    private AuthService authService;
    private User user;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
        JwtService jwtService = mock(JwtService.class);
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
}


package cm.lightway.authentication.modules.auth.service;

import cm.lightway.authentication.modules.auth.dto.LoginRequest;
import cm.lightway.authentication.modules.auth.dto.LoginResponse;
import cm.lightway.authentication.modules.auth.security.JwtService;
import cm.lightway.authentication.modules.users.entity.User;
import cm.lightway.authentication.modules.users.entity.UserStatus;
import cm.lightway.authentication.modules.users.repository.UserRepository;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public AuthService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService) {

        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
    }

    public LoginResponse login(LoginRequest request) {

        String email = request.getEmail().trim().toLowerCase();
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.UNAUTHORIZED,
                        "Email ou mot de passe incorrect"
                ));

        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(now)) {
            throw invalidCredentials();
        }

        if (user.getStatus() == UserStatus.SUSPENDED
                || user.getStatus() == UserStatus.DELETED
                || !passwordEncoder.matches(request.getPassword(), user.getPasswordHash())) {
            short failedAttempts = (short) Math.min(user.getFailedAttempts() + 1, Short.MAX_VALUE);
            user.setFailedAttempts(failedAttempts);
            user.setLockedUntil(failedAttempts >= 5 ? now.plusMinutes(15) : null);
            userRepository.save(user);
            throw invalidCredentials();
        }

        return completeLogin(user, now);
    }

    @Transactional
    public LoginResponse loginWithGoogle(
            String email,
            boolean emailVerified,
            String pictureUrl) {
        if (!emailVerified || email == null || email.isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED,
                    "Le compte Google ne possède pas une adresse e-mail vérifiée"
            );
        }

        User user = userRepository.findByEmail(email.trim().toLowerCase())
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.FORBIDDEN,
                        "Aucun compte LightWay actif n’est associé à cette adresse"
                ));
        if (user.getStatus() != UserStatus.ACTIVE || user.isMustChangePassword()) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "Ce compte doit être activé et son mot de passe temporaire changé avant la connexion Google"
            );
        }

        String validatedPictureUrl = validateGooglePictureUrl(pictureUrl);
        if (validatedPictureUrl != null) {
            user.setAvatarUrl(validatedPictureUrl);
        }
        return completeLogin(user, OffsetDateTime.now(ZoneOffset.UTC));
    }

    public LoginResponse changePassword(
            String email,
            String currentPassword,
            String newPassword) {
        if (currentPassword.getBytes(StandardCharsets.UTF_8).length > 72
                || newPassword.getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Les mots de passe ne doivent pas dépasser 72 octets UTF-8"
            );
        }
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.UNAUTHORIZED,
                        "Session utilisateur invalide"
                ));
        if (!passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
            throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED,
                    "Le mot de passe actuel est incorrect"
            );
        }
        user.setPasswordHash(passwordEncoder.encode(newPassword));
        user.setMustChangePassword(false);
        userRepository.save(user);
        return createLoginResponse(user);
    }

    private LoginResponse completeLogin(User user, OffsetDateTime now) {
        user.setStatus(UserStatus.ACTIVE);
        user.setFailedAttempts((short) 0);
        user.setLockedUntil(null);
        user.setFirstLoginAt(user.getFirstLoginAt() == null ? now : user.getFirstLoginAt());
        user.setLastLoginAt(now);
        user.setLoginCount(user.getLoginCount() + 1);
        userRepository.save(user);
        return createLoginResponse(user);
    }

    private LoginResponse createLoginResponse(User user) {
        return new LoginResponse(
                user.getEmail(),
                jwtService.generateAccessToken(
                        user,
                        userRepository.findActiveRoleCodes(user.getId()),
                        userRepository.findActivePermissionCodes(user.getId())
                ),
                900,
                user.isMustChangePassword()
        );
    }

    private String validateGooglePictureUrl(String pictureUrl) {
        if (pictureUrl == null || pictureUrl.isBlank() || pictureUrl.length() > 2048) {
            return null;
        }

        try {
            URI uri = URI.create(pictureUrl);
            String host = uri.getHost();
            if (!"https".equalsIgnoreCase(uri.getScheme())
                    || host == null
                    || uri.getUserInfo() != null
                    || !(host.equals("googleusercontent.com")
                            || host.endsWith(".googleusercontent.com"))) {
                return null;
            }
            return uri.toASCIIString();
        } catch (IllegalArgumentException exception) {
            return null;
        }
    }

    private ResponseStatusException invalidCredentials() {
        return new ResponseStatusException(
                HttpStatus.UNAUTHORIZED,
                "Email ou mot de passe incorrect"
        );
    }
}

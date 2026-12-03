
package cm.lightway.authentication.modules.auth.service;

import cm.lightway.authentication.modules.auth.dto.LoginRequest;
import cm.lightway.authentication.modules.auth.dto.LoginResponse;
import cm.lightway.authentication.modules.auth.dto.MobileLoginResponse;
import cm.lightway.authentication.modules.auth.dto.MobileUserResponse;
import cm.lightway.authentication.modules.auth.security.GoogleIdTokenVerifierService.GoogleIdentity;
import cm.lightway.authentication.modules.auth.security.JwtService;
import cm.lightway.authentication.modules.users.entity.User;
import cm.lightway.authentication.modules.users.entity.UserStatus;
import cm.lightway.authentication.modules.users.repository.UserRepository;

import java.net.URI;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AuthService {
    private static final String DEFAULT_MOBILE_ROLE = "DRIVER";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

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

    @Transactional
    public MobileLoginResponse loginOrRegisterMobileGoogle(GoogleIdentity identity) {
        if (!identity.emailVerified()
                || identity.email() == null
                || identity.email().isBlank()
                || !identity.email().contains("@")
                || identity.subject() == null
                || identity.subject().isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED,
                    "Le compte Google ne possède pas une adresse e-mail vérifiée"
            );
        }

        String email = identity.email().trim().toLowerCase();
        User user = userRepository.findByEmailIgnoreCase(email).orElse(null);
        if (user == null) {
            user = createMobileGoogleUser(identity, email);
        } else if (user.getStatus() != UserStatus.ACTIVE || user.isMustChangePassword()) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "Ce compte LightWay n’est pas autorisé à se connecter avec Google"
            );
        }

        String pictureUrl = validateGooglePictureUrl(identity.pictureUrl());
        if (pictureUrl != null) {
            user.setAvatarUrl(pictureUrl);
        }

        LoginResponse login = completeLogin(user, OffsetDateTime.now(ZoneOffset.UTC));
        return new MobileLoginResponse(
                login.getAccessToken(),
                login.getTokenType(),
                login.getExpiresIn(),
                toMobileUserResponse(user)
        );
    }

    @Transactional
    public MobileUserResponse getMobileProfile(String email) {
        return toMobileUserResponse(findActiveMobileUser(email));
    }

    @Transactional
    public MobileUserResponse acceptMobileConsent(String email, String version) {
        User user = findActiveMobileUser(email);
        user.setMobileConsentVersion(version.trim());
        user.setMobileConsentAt(OffsetDateTime.now(ZoneOffset.UTC));
        userRepository.save(user);
        return toMobileUserResponse(user);
    }

    @Transactional
    public MobileUserResponse updateMobileProfile(
            String email,
            String displayName,
            String vehicleType) {
        User user = findActiveMobileUser(email);
        user.setName(displayName.trim());
        if (vehicleType != null) {
            user.setVehicleType(vehicleType);
        }
        user.setMobileProfileCompleted(true);
        userRepository.save(user);
        return toMobileUserResponse(user);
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

    private User createMobileGoogleUser(GoogleIdentity identity, String email) {
        User user = new User();
        int atIndex = email.indexOf('@');
        String name = identity.name() == null || identity.name().isBlank()
                ? (atIndex > 0 ? email.substring(0, atIndex) : "Conducteur")
                : identity.name().trim();
        user.setName(name.substring(0, Math.min(name.length(), 120)));
        user.setEmail(email);
        user.setStatus(UserStatus.ACTIVE);
        user.setMustChangePassword(false);
        user.setPasswordHash(passwordEncoder.encode(generateUnusablePassword()));
        user.setAvatarUrl(validateGooglePictureUrl(identity.pictureUrl()));

        User savedUser = userRepository.saveAndFlush(user);
        if (userRepository.assignRole(savedUser.getId(), DEFAULT_MOBILE_ROLE) != 1) {
            throw new IllegalStateException(
                    "Le rôle " + DEFAULT_MOBILE_ROLE + " doit exister avant la création d’un compte mobile."
            );
        }
        return savedUser;
    }

    private User findActiveMobileUser(String email) {
        User user = userRepository.findByEmailIgnoreCase(email.trim())
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.UNAUTHORIZED,
                        "Session utilisateur invalide"
                ));
        if (user.getStatus() != UserStatus.ACTIVE) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "Ce compte LightWay n’est pas actif"
            );
        }
        return user;
    }

    private MobileUserResponse toMobileUserResponse(User user) {
        List<String> roles = userRepository.findActiveRoleCodes(user.getId());
        if (roles.isEmpty()) {
            throw new IllegalStateException("Aucun rôle actif n’est attribué à ce compte.");
        }
        return new MobileUserResponse(
                user.getId(),
                user.getName(),
                user.getEmail(),
                user.getAvatarUrl(),
                roles.get(0),
                user.isMobileProfileCompleted(),
                user.getMobileConsentAt() != null,
                user.getVehicleType()
        );
    }

    private String generateUnusablePassword() {
        byte[] randomBytes = new byte[48];
        SECURE_RANDOM.nextBytes(randomBytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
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

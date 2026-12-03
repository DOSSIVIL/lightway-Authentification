package cm.lightway.authentication.modules.auth.service;

import cm.lightway.authentication.modules.auth.dto.ConfirmPasswordResetRequest;
import cm.lightway.authentication.modules.users.entity.User;
import cm.lightway.authentication.modules.users.repository.UserRepository;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.UriComponentsBuilder;

@Service
public class PasswordResetService {
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JavaMailSender mailSender;
    private final SecureRandom secureRandom = new SecureRandom();
    private final String frontendUrl;
    private final String mailFrom;
    private final String mailUsername;
    private final String mailPassword;
    private final long resetTtlMinutes;

    public PasswordResetService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JavaMailSender mailSender,
            @Value("${app.auth.frontend-url}") String frontendUrl,
            @Value("${MAIL_FROM:LightWay Cameroon <no-reply@lightway.cm>}") String mailFrom,
            @Value("${MAIL_USERNAME:}") String mailUsername,
            @Value("${MAIL_PASSWORD:}") String mailPassword,
            @Value("${app.auth.reset-ttl-minutes:30}") long resetTtlMinutes) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.mailSender = mailSender;
        this.frontendUrl = frontendUrl;
        this.mailFrom = mailFrom;
        this.mailUsername = mailUsername;
        this.mailPassword = mailPassword;
        this.resetTtlMinutes = resetTtlMinutes;
    }

    @Transactional
    public void requestReset(String email) {
        if (mailUsername.isBlank() || mailPassword.isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "Le service de récupération du mot de passe n’est pas configuré"
            );
        }

        User user = userRepository.findByEmail(email.trim().toLowerCase()).orElse(null);
        if (user == null) {
            return;
        }

        byte[] randomToken = new byte[32];
        secureRandom.nextBytes(randomToken);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(randomToken);
        String tokenHash = hashToken(token);
        user.setResetPasswordTokenHash(tokenHash);
        user.setResetPasswordExpiresAt(
                OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(resetTtlMinutes)
        );
        userRepository.save(user);

        String resetUrl = UriComponentsBuilder.fromUriString(frontendUrl)
                .path("/reset-password")
                .queryParam("token", token)
                .build()
                .encode()
                .toUriString();
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(mailFrom);
        message.setTo(user.getEmail());
        message.setSubject("Réinitialisation de votre mot de passe LightWay");
        message.setText(
                "Bonjour " + user.getName() + ",\n\n"
                + "Pour choisir un nouveau mot de passe, ouvrez ce lien :\n"
                + resetUrl + "\n\n"
                + "Ce lien expire dans " + resetTtlMinutes
                + " minutes. Si vous n’êtes pas à l’origine de cette demande, ignorez ce message."
        );
        try {
            mailSender.send(message);
        } catch (MailException exception) {
            user.setResetPasswordTokenHash(null);
            user.setResetPasswordExpiresAt(null);
            userRepository.save(user);
            throw new ResponseStatusException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "Impossible d’envoyer l’e-mail de réinitialisation",
                    exception
            );
        }
    }

    @Transactional
    public void confirmReset(ConfirmPasswordResetRequest request) {
        if (request.getPassword().getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Le mot de passe ne doit pas dépasser 72 octets UTF-8"
            );
        }
        User user = userRepository.findByResetPasswordTokenHash(hashToken(request.getToken()))
                .filter(candidate ->
                        candidate.getResetPasswordExpiresAt() != null
                        && candidate.getResetPasswordExpiresAt().isAfter(
                                OffsetDateTime.now(ZoneOffset.UTC)
                        )
                )
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.BAD_REQUEST,
                        "Le lien de réinitialisation est invalide ou expiré"
                ));
        user.setPasswordHash(passwordEncoder.encode(request.getPassword()));
        user.setMustChangePassword(false);
        user.setResetPasswordTokenHash(null);
        user.setResetPasswordExpiresAt(null);
        user.setFailedAttempts((short) 0);
        user.setLockedUntil(null);
        userRepository.save(user);
    }

    private String hashToken(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is required", exception);
        }
    }
}

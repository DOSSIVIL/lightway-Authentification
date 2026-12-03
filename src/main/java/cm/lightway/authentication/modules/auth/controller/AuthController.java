
package cm.lightway.authentication.modules.auth.controller;

import cm.lightway.authentication.modules.auth.dto.LoginRequest;
import cm.lightway.authentication.modules.auth.dto.LoginResponse;
import cm.lightway.authentication.modules.auth.dto.ChangePasswordRequest;
import cm.lightway.authentication.modules.auth.dto.ConfirmPasswordResetRequest;
import cm.lightway.authentication.modules.auth.dto.GoogleCodeExchangeRequest;
import cm.lightway.authentication.modules.auth.dto.PasswordResetRequest;
import cm.lightway.authentication.modules.auth.security.OneTimeLoginCodeStore;
import cm.lightway.authentication.modules.auth.service.AuthService;
import cm.lightway.authentication.modules.auth.service.PasswordResetService;
import jakarta.validation.Valid;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthService authService;
    private final PasswordResetService passwordResetService;
    private final OneTimeLoginCodeStore googleCodeStore;

    public AuthController(
            AuthService authService,
            PasswordResetService passwordResetService,
            OneTimeLoginCodeStore googleCodeStore) {
        this.authService = authService;
        this.passwordResetService = passwordResetService;
        this.googleCodeStore = googleCodeStore;
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(
            @Valid @RequestBody LoginRequest request) {

        LoginResponse response = authService.login(request);

        return ResponseEntity.ok(response);
    }

    @PostMapping("/change-password")
    public ResponseEntity<LoginResponse> changePassword(
            Authentication authentication,
            @Valid @RequestBody ChangePasswordRequest request) {
        return ResponseEntity.ok(authService.changePassword(
                authentication.getName(),
                request.getCurrentPassword(),
                request.getNewPassword()
        ));
    }

    @PostMapping("/google/exchange")
    public ResponseEntity<LoginResponse> exchangeGoogleCode(
            @Valid @RequestBody GoogleCodeExchangeRequest request) {
        return ResponseEntity.ok(googleCodeStore.consume(request.getCode()));
    }

    @PostMapping("/password-reset")
    public ResponseEntity<?> requestPasswordReset(
            @Valid @RequestBody PasswordResetRequest request) {
        passwordResetService.requestReset(request.getEmail());
        return ResponseEntity.ok(Map.of(
                "message",
                "Si cette adresse est associée à un compte, un e-mail de réinitialisation a été envoyé."
        ));
    }

    @PostMapping("/password-reset/confirm")
    public ResponseEntity<?> confirmPasswordReset(
            @Valid @RequestBody ConfirmPasswordResetRequest request) {
        passwordResetService.confirmReset(request);
        return ResponseEntity.ok(Map.of(
                "message",
                "Votre mot de passe a été réinitialisé."
        ));
    }
}

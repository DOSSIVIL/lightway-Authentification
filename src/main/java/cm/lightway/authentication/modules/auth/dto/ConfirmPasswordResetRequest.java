package cm.lightway.authentication.modules.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public class ConfirmPasswordResetRequest {
    @NotBlank
    @Size(min = 32, max = 128)
    private String token;

    @NotBlank
    @Size(min = 8, max = 72)
    private String password;

    public String getToken() {
        return token;
    }

    public void setToken(String token) {
        this.token = token;
    }

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }
}

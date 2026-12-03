
package cm.lightway.authentication.modules.auth.dto;

import java.util.UUID;

public class LoginResponse {

    private UUID id;
    private String email;
    private String role;
    private String accessToken;
    private String refreshToken;

    public LoginResponse(
            UUID id,
            String email,
            String role,
            String accessToken,
            String refreshToken) {

        this.id = id;
        this.email = email;
        this.role = role;
        this.accessToken = accessToken;
        this.refreshToken = refreshToken;
    }

    public UUID getId() {
        return id;
    }

    public String getEmail() {
        return email;
    }

    public String getRole() {
        return role;
    }

    public String getAccessToken() {
        return accessToken;
    }

    public String getRefreshToken() {
        return refreshToken;
    }
}

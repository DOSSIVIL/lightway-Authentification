
package cm.lightway.authentication.modules.auth.dto;

public class LoginResponse {

    private String email;
    private String accessToken;
    private String tokenType;
    private long expiresIn;
    private boolean mustChangePassword;

    public LoginResponse(
            String email,
            String accessToken,
            long expiresIn,
            boolean mustChangePassword) {
        this.email = email;
        this.accessToken = accessToken;
        this.tokenType = "Bearer";
        this.expiresIn = expiresIn;
        this.mustChangePassword = mustChangePassword;
    }

    public String getEmail() {
        return email;
    }

    public String getAccessToken() {
        return accessToken;
    }

    public String getTokenType() {
        return tokenType;
    }

    public long getExpiresIn() {
        return expiresIn;
    }

    public boolean isMustChangePassword() {
        return mustChangePassword;
    }
}

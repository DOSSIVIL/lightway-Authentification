
package cm.lightway.authentication.modules.users.entity;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import java.util.UUID;

@Entity
@Table(name = "users")
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(nullable = false, length = 120)
    private String name;

    @Column(nullable = false, unique = true, length = 254)
    private String email;

    @Column(name = "\"avatarUrl\"", length = 2048)
    private String avatarUrl;

    @Column(name = "\"mobileConsentVersion\"", length = 50)
    private String mobileConsentVersion;

    @Column(name = "\"mobileConsentAt\"")
    private java.time.OffsetDateTime mobileConsentAt;

    @Column(name = "\"mobileProfileCompleted\"", nullable = false)
    private boolean mobileProfileCompleted;

    @Column(name = "\"vehicleType\"", length = 20)
    private String vehicleType;

    @Column(name = "\"passwordHash\"", nullable = false)
    private String passwordHash;

    @Enumerated(EnumType.STRING)
    @JdbcTypeCode(SqlTypes.NAMED_ENUM)
    @Column(nullable = false, columnDefinition = "users_status_enum")
    private UserStatus status;

    @Column(name = "\"mustChangePassword\"", nullable = false)
    private boolean mustChangePassword;

    @Column(name = "\"firstLoginAt\"")
    private java.time.OffsetDateTime firstLoginAt;

    @Column(name = "\"lastLoginAt\"")
    private java.time.OffsetDateTime lastLoginAt;

    @Column(name = "\"loginCount\"", nullable = false)
    private int loginCount;

    @Column(name = "\"failedAttempts\"", nullable = false)
    private short failedAttempts;

    @Column(name = "\"lockedUntil\"")
    private java.time.OffsetDateTime lockedUntil;

    @Column(name = "\"resetPasswordTokenHash\"")
    private String resetPasswordTokenHash;

    @Column(name = "\"resetPasswordExpiresAt\"")
    private java.time.OffsetDateTime resetPasswordExpiresAt;

    public User() {
    }

    public UUID getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getAvatarUrl() {
        return avatarUrl;
    }

    public void setAvatarUrl(String avatarUrl) {
        this.avatarUrl = avatarUrl;
    }

    public String getMobileConsentVersion() {
        return mobileConsentVersion;
    }

    public void setMobileConsentVersion(String mobileConsentVersion) {
        this.mobileConsentVersion = mobileConsentVersion;
    }

    public java.time.OffsetDateTime getMobileConsentAt() {
        return mobileConsentAt;
    }

    public void setMobileConsentAt(java.time.OffsetDateTime mobileConsentAt) {
        this.mobileConsentAt = mobileConsentAt;
    }

    public boolean isMobileProfileCompleted() {
        return mobileProfileCompleted;
    }

    public void setMobileProfileCompleted(boolean mobileProfileCompleted) {
        this.mobileProfileCompleted = mobileProfileCompleted;
    }

    public String getVehicleType() {
        return vehicleType;
    }

    public void setVehicleType(String vehicleType) {
        this.vehicleType = vehicleType;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public UserStatus getStatus() {
        return status;
    }

    public void setStatus(UserStatus status) {
        this.status = status;
    }

    public boolean isMustChangePassword() {
        return mustChangePassword;
    }

    public java.time.OffsetDateTime getFirstLoginAt() {
        return firstLoginAt;
    }

    public void setFirstLoginAt(java.time.OffsetDateTime firstLoginAt) {
        this.firstLoginAt = firstLoginAt;
    }

    public void setLastLoginAt(java.time.OffsetDateTime lastLoginAt) {
        this.lastLoginAt = lastLoginAt;
    }

    public int getLoginCount() {
        return loginCount;
    }

    public void setLoginCount(int loginCount) {
        this.loginCount = loginCount;
    }

    public short getFailedAttempts() {
        return failedAttempts;
    }

    public void setFailedAttempts(short failedAttempts) {
        this.failedAttempts = failedAttempts;
    }

    public java.time.OffsetDateTime getLockedUntil() {
        return lockedUntil;
    }

    public void setLockedUntil(java.time.OffsetDateTime lockedUntil) {
        this.lockedUntil = lockedUntil;
    }

    public void setPasswordHash(String passwordHash) {
        this.passwordHash = passwordHash;
    }

    public void setMustChangePassword(boolean mustChangePassword) {
        this.mustChangePassword = mustChangePassword;
    }

    public String getResetPasswordTokenHash() {
        return resetPasswordTokenHash;
    }

    public void setResetPasswordTokenHash(String resetPasswordTokenHash) {
        this.resetPasswordTokenHash = resetPasswordTokenHash;
    }

    public java.time.OffsetDateTime getResetPasswordExpiresAt() {
        return resetPasswordExpiresAt;
    }

    public void setResetPasswordExpiresAt(java.time.OffsetDateTime resetPasswordExpiresAt) {
        this.resetPasswordExpiresAt = resetPasswordExpiresAt;
    }
}

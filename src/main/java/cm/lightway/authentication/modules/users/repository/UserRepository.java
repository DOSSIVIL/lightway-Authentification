
package cm.lightway.authentication.modules.users.repository;

import cm.lightway.authentication.modules.users.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<User, UUID> {

    Optional<User> findByEmail(String email);

    Optional<User> findByResetPasswordTokenHash(String tokenHash);

    @Query(value = """
            SELECT DISTINCT r.code
            FROM user_roles ur
            JOIN roles r ON r.id = ur."roleId"
            WHERE ur."userId" = :userId
              AND (ur."expiresAt" IS NULL OR ur."expiresAt" > CURRENT_TIMESTAMP)
            ORDER BY r.code
            """, nativeQuery = true)
    List<String> findActiveRoleCodes(@Param("userId") UUID userId);

    @Query(value = """
            SELECT DISTINCT p.code
            FROM user_roles ur
            JOIN roles r ON r.id = ur."roleId"
            JOIN role_permissions rp ON rp."roleId" = r.id
            JOIN permissions p ON p.id = rp."permissionId"
            WHERE ur."userId" = :userId
              AND (ur."expiresAt" IS NULL OR ur."expiresAt" > CURRENT_TIMESTAMP)
            ORDER BY p.code
            """, nativeQuery = true)
    List<String> findActivePermissionCodes(@Param("userId") UUID userId);
}

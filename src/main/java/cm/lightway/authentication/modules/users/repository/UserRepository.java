
package cm.lightway.authentication.modules.users.repository;

import cm.lightway.authentication.modules.users.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<User, UUID> {

    Optional<User> findByEmail(String email);

    Optional<User> findByEmailIgnoreCase(String email);

    Optional<User> findByResetPasswordTokenHash(String tokenHash);

    @Modifying
    @Query(value = """
            INSERT INTO user_roles ("userId", "roleId")
            SELECT :userId, r.id
            FROM roles r
            WHERE r.code = :roleCode
            """, nativeQuery = true)
    int assignRole(@Param("userId") UUID userId, @Param("roleCode") String roleCode);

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

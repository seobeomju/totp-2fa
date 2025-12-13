package com.seobeomju.totp2fa.repository;

import com.seobeomju.totp2fa.domain.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

// @Repository 어노테이션 안 붙여도 됨 (JpaRepository 구현체가 자동 빈 등록)
public interface UserRepository extends JpaRepository<User, Long> {

    Optional<User> findByUsername(String username);
}

package com.security.Jwt.Security.repository;

import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import org.springframework.web.bind.annotation.RestController;

import com.security.Jwt.Security.model.Users;
@Repository
public interface UserRepository extends JpaRepository<Users, Integer>{
	
	Optional<Users>findByUsername(String username);
	


	

}

package com.security.Jwt.Security.security;


import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Component;

import com.security.Jwt.Security.model.Role;
import com.security.Jwt.Security.model.Users;
import com.security.Jwt.Security.repository.UserRepository;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

@Component
public class JwtUtil {

	// secret key
	private static final String SECRET ="myverysecuresecretkeymyverysecuresecretkey123456789";
    private static final SecretKey secretKey =Keys.hmacShaKeyFor(SECRET.getBytes());

	//expiration time
	private final int jwtexpirationMs = 86400000; // 1day in millisecond

	@Autowired
	private UserRepository userRepo;

	// generate token
    public String generateToken(String username) {

		Users user = userRepo.findByUsername(username).orElseThrow(()-> new UsernameNotFoundException("username "+username+"not found"));
		Set<Role> roles =user.getRoles();

		List<String> rolenames =roles.stream().map(Role::getRolename).collect(Collectors.toList());

		return Jwts.builder()  // add roles to token
				.subject(username)
				.claim("roles", rolenames)
				.issuedAt(new Date())
				.expiration(new Date(new Date().getTime()+jwtexpirationMs))
				.signWith(secretKey)
				.compact();
	}
    
    // extract token
    public String extractUsername(String token) {

    	    return Jwts.parser()
    	            .verifyWith(secretKey)
    	            .build()
    	            .parseSignedClaims(token)
    	            .getPayload()
    	            .getSubject();
    	}

    // extract roles
    public Set<String> extractRole(String token) {

        List<?> roles = Jwts.parser()
                .verifyWith(secretKey)
                .build()
                .parseSignedClaims(token)
                .getPayload()
                .get("roles", List.class);

        return roles.stream()
                .map(Object::toString)
                .collect(Collectors.toSet());
    }
    
    // token validation
    public boolean isTokenValid(String token) {

        try {
            Jwts.parser()
                    .verifyWith(secretKey)
                    .build()
                    .parseSignedClaims(token);

            return true;

        } catch (Exception e) {
            return false;
        }
    }
    }


//syntax
//Claims claims = Jwts.parser()
//.verifyWith(secretKey)   // key must be SecretKey
//.build()
//.parseSignedClaims(token)
//.getPayload();
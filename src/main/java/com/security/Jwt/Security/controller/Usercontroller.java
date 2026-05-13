package com.security.Jwt.Security.controller;

import java.util.Set;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.security.Jwt.Security.security.JwtUtil;

@RestController
@RequestMapping("/api")
public class Usercontroller {

	@Autowired
	private JwtUtil jwtutil;

	@Value("${role.admin}")
	private String roleadmin;

	@Value("${role.user}")
	private String roleuser;

	@GetMapping("/protectedData")
	public ResponseEntity<String> getProtectedData(@RequestHeader("Authorization") String token){
		if(token != null && token.startsWith("Bearer ")) {
			String jwttoken =token.substring(7).trim();

			try {
				if(jwtutil.isTokenValid(jwttoken)) {
					String name = jwtutil.extractUsername(jwttoken);  // extract name

					Set<String> roles = jwtutil.extractRole(jwttoken); //extract role

					if(roles.contains(roleadmin)) {
						return ResponseEntity.ok("Welcome "+name+" Admin");
					} else if(roles.contains(roleuser)) {
						return ResponseEntity.ok("Welcome "+name+" User");
					} else {
						return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("you dont have a access !");
					}

				}

			}
			catch(Exception e) {
			return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Invalid Token");
			}
		}
		
		return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Authorization header is missing or invalid");

	} 
	
}

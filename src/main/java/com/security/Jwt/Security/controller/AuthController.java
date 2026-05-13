package com.security.Jwt.Security.controller;

import java.util.HashSet;
import java.util.Set;

import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.security.Jwt.Security.dto.RegisterRequest;
import com.security.Jwt.Security.model.Role;
import com.security.Jwt.Security.model.Users;
import com.security.Jwt.Security.repository.RoleRepository;
import com.security.Jwt.Security.repository.UserRepository;
import com.security.Jwt.Security.security.JwtUtil;

import lombok.AllArgsConstructor;

@RestController
@AllArgsConstructor
@RequestMapping("/auth")
public class AuthController {

	private final AuthenticationManager authenticationManager ;
	private final JwtUtil jwtutil ;
	private UserRepository userRepo;
	private RoleRepository roleRepo;
	private PasswordEncoder passwordEncoder;

	//api
     
	@PostMapping("/register")
	public ResponseEntity<String> register(@RequestBody RegisterRequest registerUser){  // Create NEW USER , Assign EXISTING ROLE
		

		if(userRepo.findByUsername(registerUser.getUsername()).isPresent()){
			return ResponseEntity.badRequest().body("username is already exists");
		}

		Users newuser = new Users();
		newuser.setUsername(registerUser.getUsername());
		String encodedpassword =	passwordEncoder.encode(registerUser.getPassword());
		newuser.setPassword(encodedpassword);
		System.out.println(encodedpassword);

		// convert rolename to roleEntity and assign to user

		Set<Role> roles = new HashSet<>();

		for(String rolename : registerUser.getRoles()) {
			Role role =  roleRepo.findByRolename(rolename).orElseThrow(()-> new RuntimeException("role not found"));
			roles.add(role);
		}
		
		newuser.setRoles(roles);
		userRepo.save(newuser);
		return ResponseEntity.ok("user registered successfully");

	}
	
	@PostMapping("/login")
	public ResponseEntity<String> login(@RequestBody Users loginrequest){
		
		try {
			authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(loginrequest.getUsername(), loginrequest.getPassword()));
		}
		catch(Exception e) {
			System.out.println("exception"+e);
		}
		
	    String token = jwtutil.generateToken(loginrequest.getUsername());
		return ResponseEntity.ok(token);
	}

}

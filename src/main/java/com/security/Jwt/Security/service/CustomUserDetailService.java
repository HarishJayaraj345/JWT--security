package com.security.Jwt.Security.service;

import java.util.stream.Collectors;

import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import com.security.Jwt.Security.model.Users;
import com.security.Jwt.Security.repository.UserRepository;

import lombok.AllArgsConstructor;

@Service
@AllArgsConstructor
public class CustomUserDetailService implements UserDetailsService {
	
	private UserRepository userRepo;

	@Override
	public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
		
	Users user = userRepo.findByUsername(username).orElseThrow(()-> new UsernameNotFoundException("user name "+username+"not found"));
		return org.springframework.security.core.userdetails.User
				                                            .builder()
				                                            .username(user.getUsername())
				                                            .password(user.getPassword())
				                                            .authorities(user.getRoles().stream().map(roles -> new SimpleGrantedAuthority(roles.getRolename())).collect(Collectors.toList()))
				                                            .build();
				                                            
		
	}

}



















/* 
 *               for (GrantedAuthority auth : authorities) {
                   if(auth.getAuthority().equals("ROLE_ADMIN")) {
                     allow();
                      }
                   }
                   
                   Spring Security uses GrantedAuthority objects (instead of normal strings)
                   so it can uniformly read user permissions during authorization and decide whether access should be granted or denied.
 */

package com.security.Jwt.Security.security;

import java.io.IOException;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.security.Jwt.Security.service.CustomUserDetailService;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.AllArgsConstructor;

@Component
@AllArgsConstructor
public class JwtAthenticationFilter extends OncePerRequestFilter {

	private final JwtUtil jwtutil ;
	private final CustomUserDetailService customuUerService ;


	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {

	    String token = request.getHeader("Authorization");

	    if (token != null && token.startsWith("Bearer ")) {

	        token = token.substring(7).trim();

	        String username = jwtutil.extractUsername(token);

	        if (username != null &&
	            SecurityContextHolder.getContext().getAuthentication() == null) {

	            UserDetails userDetails =customuUerService.loadUserByUsername(username);

	            if (jwtutil.isTokenValid(token)) {

	                UsernamePasswordAuthenticationToken authToken =new UsernamePasswordAuthenticationToken( userDetails, null, userDetails.getAuthorities());

	                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

	                SecurityContextHolder.getContext() .setAuthentication(authToken);
	            }
	        }
	    }

	    filterChain.doFilter(request, response);
	}

}

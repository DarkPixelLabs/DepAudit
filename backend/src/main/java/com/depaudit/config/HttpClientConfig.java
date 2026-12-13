package com.depaudit.config;
import java.time.Duration;
import org.springframework.context.annotation.*;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;
@Configuration public class HttpClientConfig { @Bean RestClient osvRestClient(){var f=new SimpleClientHttpRequestFactory();f.setConnectTimeout(Duration.ofSeconds(5));f.setReadTimeout(Duration.ofSeconds(20));return RestClient.builder().baseUrl("https://api.osv.dev").requestFactory(f).build();} @Bean RestClient githubRestClient(){var f=new SimpleClientHttpRequestFactory();f.setConnectTimeout(Duration.ofSeconds(5));f.setReadTimeout(Duration.ofSeconds(15));return RestClient.builder().requestFactory(f).build();} }
package com.depaudit.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;
import org.springframework.http.MediaType;
import java.util.List;
import static org.mockito.Answers.RETURNS_DEEP_STUBS;

class OsvClientServiceTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test void fetchesFullDetailsAndDeduplicatesIdsAcrossDependencies() {
        RestClient client = mock(RestClient.class, RETURNS_DEEP_STUBS);
        when(client.post().uri("/v1/querybatch").contentType(MediaType.APPLICATION_JSON)
                .body(any(Object.class)).retrieve().body(JsonNode.class))
                .thenReturn(json("{\"results\":[{\"vulns\":[{\"id\":\"GHSA-test\"}]},{\"vulns\":[{\"id\":\"GHSA-test\"}]}]}"));
        when(client.get().uri("/v1/vulns/{id}", "GHSA-test").retrieve().body(JsonNode.class))
                .thenReturn(json("{\"id\":\"GHSA-test\",\"summary\":\"detail\"}"));
        clearInvocations(client);
        var service = new OsvClientService(client, mapper);
        var deps = List.of(new PomParserService.MavenDependency("g","a","1"),
                new PomParserService.MavenDependency("g","b","1"));
        var result = service.queryBatch(deps);
        assertEquals("detail", result.get(0).path("vulns").get(0).path("summary").asText());
        assertEquals("detail", result.get(1).path("vulns").get(0).path("summary").asText());
        verify(client, times(1)).get();
    }

    @Test void continuesWhenOneDetailCannotBeFetched() {
        RestClient client = mock(RestClient.class, RETURNS_DEEP_STUBS);
        when(client.post().uri("/v1/querybatch").contentType(MediaType.APPLICATION_JSON)
                .body(any()).retrieve().body(JsonNode.class))
                .thenReturn(json("{\"results\":[{\"vulns\":[{\"id\":\"GHSA-broken\"}]}]}"));
        when(client.get().uri("/v1/vulns/{id}", "GHSA-broken").retrieve().body(JsonNode.class))
                .thenThrow(new org.springframework.web.client.ResourceAccessException("offline"));
        clearInvocations(client);
        var service = new OsvClientService(client, mapper);
        var result = service.queryBatch(List.of(new PomParserService.MavenDependency("g","a","1")));
        assertEquals("GHSA-broken", result.get(0).path("vulns").get(0).path("id").asText());
        assertFalse(result.get(0).path("vulns").get(0).has("summary"));
    }

    @Test void followsPaginationTokenAndKeepsBothPages() {
        RestClient client = mock(RestClient.class, RETURNS_DEEP_STUBS);
        when(client.post().uri("/v1/querybatch").contentType(MediaType.APPLICATION_JSON)
                .body(any()).retrieve().body(JsonNode.class))
                .thenReturn(json("{\"results\":[{\"vulns\":[{\"id\":\"GHSA-one\"}]}],\"next_page_token\":\"next\"}"))
                .thenReturn(json("{\"results\":[{\"vulns\":[{\"id\":\"GHSA-two\"}]}]}"));
        when(client.get().uri("/v1/vulns/{id}", "GHSA-one").retrieve().body(JsonNode.class))
                .thenReturn(json("{\"id\":\"GHSA-one\"}"));
        when(client.get().uri("/v1/vulns/{id}", "GHSA-two").retrieve().body(JsonNode.class))
                .thenReturn(json("{\"id\":\"GHSA-two\"}"));
        clearInvocations(client);
        var service = new OsvClientService(client, mapper);
        var result = service.queryBatch(List.of(new PomParserService.MavenDependency("g","a","1")));
        assertEquals(2, result.get(0).path("vulns").size());
        assertEquals("GHSA-two", result.get(0).path("vulns").get(1).path("id").asText());
    }

    private JsonNode json(String value) {
        try { return mapper.readTree(value); } catch (Exception e) { throw new AssertionError(e); }
    }
}
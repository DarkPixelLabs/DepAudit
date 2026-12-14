package com.depaudit.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.*;
import static org.springframework.test.web.client.response.MockRestResponseCreators.*;
import static org.springframework.http.HttpMethod.*;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.hamcrest.Matchers.containsString;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

class OsvClientServiceTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test void fetchesFullDetailsAndDeduplicatesIdsAcrossDependencies() {
        var builder = RestClient.builder().baseUrl("https://api.osv.dev");
        var server = MockRestServiceServer.bindTo(builder).build();
        server.expect(requestTo("https://api.osv.dev/v1/querybatch")).andExpect(method(POST))
                .andRespond(withSuccess("{\"results\":[{\"vulns\":[{\"id\":\"GHSA-test\"}]},{\"vulns\":[{\"id\":\"GHSA-test\"}]}]}", APPLICATION_JSON));
        server.expect(requestTo("https://api.osv.dev/v1/vulns/GHSA-test")).andExpect(method(GET))
                .andRespond(withSuccess("{\"id\":\"GHSA-test\",\"summary\":\"detail\"}", APPLICATION_JSON));
        var service = new OsvClientService(builder.build(), mapper);
        var deps = List.of(new PomParserService.MavenDependency("g","a","1"),
                new PomParserService.MavenDependency("g","b","1"));
        var result = service.queryBatch(deps);
        assertEquals("detail", result.get(0).path("vulns").get(0).path("summary").asText());
        assertEquals("detail", result.get(1).path("vulns").get(0).path("summary").asText());
        server.verify();
    }

    @Test void continuesWhenOneDetailCannotBeFetched() {
        var builder = RestClient.builder().baseUrl("https://api.osv.dev");
        var server = MockRestServiceServer.bindTo(builder).build();
        server.expect(requestTo("https://api.osv.dev/v1/querybatch")).andExpect(method(POST))
                .andRespond(withSuccess("{\"results\":[{\"vulns\":[{\"id\":\"GHSA-broken\"}]}]}", APPLICATION_JSON));
        server.expect(org.springframework.test.web.client.ExpectedCount.times(3),
                requestTo("https://api.osv.dev/v1/vulns/GHSA-broken")).andExpect(method(GET))
                .andRespond(withServerError());
        var service = new OsvClientService(builder.build(), mapper);
        var result = service.queryBatch(List.of(new PomParserService.MavenDependency("g","a","1")));
        assertEquals("GHSA-broken", result.get(0).path("vulns").get(0).path("id").asText());
        assertFalse(result.get(0).path("vulns").get(0).has("summary"));
        server.verify();
    }

    @Test void followsPaginationTokenAndKeepsBothPages() {
        var builder = RestClient.builder().baseUrl("https://api.osv.dev");
        var server = MockRestServiceServer.bindTo(builder).ignoreExpectOrder(true).build();
        server.expect(requestTo("https://api.osv.dev/v1/querybatch")).andExpect(method(POST))
                .andRespond(withSuccess("{\"results\":[{\"vulns\":[{\"id\":\"GHSA-one\"}]}],\"next_page_token\":\"next\"}", APPLICATION_JSON));
        server.expect(requestTo("https://api.osv.dev/v1/querybatch")).andExpect(method(POST))
                .andExpect(content().string(containsString("\"page_token\":\"next\"")))
                .andRespond(withSuccess("{\"results\":[{\"vulns\":[{\"id\":\"GHSA-two\"}]}]}", APPLICATION_JSON));
        server.expect(requestTo("https://api.osv.dev/v1/vulns/GHSA-one")).andExpect(method(GET))
                .andRespond(withSuccess("{\"id\":\"GHSA-one\"}", APPLICATION_JSON));
        server.expect(requestTo("https://api.osv.dev/v1/vulns/GHSA-two")).andExpect(method(GET))
                .andRespond(withSuccess("{\"id\":\"GHSA-two\"}", APPLICATION_JSON));
        var service = new OsvClientService(builder.build(), mapper);
        var result = service.queryBatch(List.of(new PomParserService.MavenDependency("g","a","1")));
        assertEquals(2, result.get(0).path("vulns").size());
        assertEquals("GHSA-two", result.get(0).path("vulns").get(1).path("id").asText());
        server.verify();
    }
}
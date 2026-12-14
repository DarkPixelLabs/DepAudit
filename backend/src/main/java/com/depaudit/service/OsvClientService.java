package com.depaudit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;
import java.util.concurrent.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

@Service
public class OsvClientService {
    private static final Logger log = LoggerFactory.getLogger(OsvClientService.class);
    private static final int MAX_ATTEMPTS = 3;
    private static final int BATCH_SIZE = 1000;
    private static final int DETAIL_CONCURRENCY = 6;
    private final RestClient client;
    private final ObjectMapper mapper;

    public OsvClientService(@Qualifier("osvRestClient") RestClient client, ObjectMapper mapper) {
        this.client = client;
        this.mapper = mapper;
    }

    /** Returns one result per input dependency, with each vulns entry enriched with full OSV data. */
    public List<JsonNode> queryBatch(List<PomParserService.MavenDependency> dependencies) {
        List<JsonNode> results = new ArrayList<>(Collections.nCopies(dependencies.size(), null));
        List<Integer> indexes = new ArrayList<>();
        List<Map<String, Object>> queries = new ArrayList<>();
        for (int i = 0; i < dependencies.size(); i++) {
            var dep = dependencies.get(i);
            if ("UNRESOLVED".equals(dep.version())) {
                results.set(i, mapper.createObjectNode().set("vulns", mapper.createArrayNode()));
            } else {
                indexes.add(i);
                queries.add(Map.of("package", Map.of("name", dep.groupId() + ":" + dep.artifactId(),
                        "ecosystem", "Maven"), "version", dep.version()));
            }
        }

        Map<String, JsonNode> detailCache = new ConcurrentHashMap<>();
        Map<String, CompletableFuture<JsonNode>> inFlight = new ConcurrentHashMap<>();
        Map<Integer, com.fasterxml.jackson.databind.node.ArrayNode> accumulated = new HashMap<>();
        ExecutorService executor = Executors.newFixedThreadPool(DETAIL_CONCURRENCY);
        try {
            for (int start = 0; start < queries.size(); start += BATCH_SIZE) {
                int end = Math.min(start + BATCH_SIZE, queries.size());
                for (int j = start; j < end; j++) accumulated.put(indexes.get(j), mapper.createArrayNode());
                String pageToken = null;
                do {
                    Map<String, Object> body = new HashMap<>();
                    body.put("queries", queries.subList(start, end));
                    if (pageToken != null && !pageToken.isBlank()) body.put("page_token", pageToken);
                    JsonNode page = retry(() -> client.post().uri("/v1/querybatch")
                            .contentType(MediaType.APPLICATION_JSON).body(body).retrieve().body(JsonNode.class),
                            "OSV querybatch");
                    JsonNode batch = page == null ? null : page.path("results");
                    for (int j = start; j < end; j++) {
                        int local = j - start;
                        int outputIndex = indexes.get(j);
                        JsonNode queryResult = batch != null && local < batch.size()
                                ? batch.get(local) : mapper.createObjectNode();
                        JsonNode ids = queryResult.path("vulns");
                        var enriched = accumulated.get(outputIndex);
                        Set<String> seenForDependency = new HashSet<>();
                        if (ids.isArray()) {
                            for (JsonNode item : ids) {
                                String id = item.path("id").asText("");
                                if (id.isBlank() || !seenForDependency.add(id)) continue;
                                CompletableFuture<JsonNode> future = inFlight.computeIfAbsent(id,
                                        key -> CompletableFuture.supplyAsync(() -> fetchDetail(key, detailCache), executor));
                                JsonNode detail;
                                try {
                                    detail = future.join();
                                } catch (CompletionException ex) {
                                    log.warn("Unable to enrich OSV vulnerability {}; retaining ID only", id, ex.getCause());
                                    detail = mapper.createObjectNode().put("id", id);
                                }
                                enriched.add(detail);
                            }
                        }
                        // Keep page results accumulated until pagination is complete.
                    }
                    pageToken = page == null ? null : page.path("next_page_token").asText(null);
                } while (pageToken != null && !pageToken.isBlank());
                for (int j = start; j < end; j++) {
                    int outputIndex = indexes.get(j);
                    results.set(outputIndex, mapper.createObjectNode().set("vulns", accumulated.get(outputIndex)));
                }
            }
        } finally {
            executor.shutdown();
        }
        return results;
    }

    private JsonNode fetchDetail(String id, Map<String, JsonNode> cache) {
        JsonNode cached = cache.get(id);
        if (cached != null) return cached;
        try {
            JsonNode detail = retry(() -> client.get().uri("/v1/vulns/{id}", id).retrieve()
                    .body(JsonNode.class), "OSV vulnerability " + id);
            if (detail != null) cache.put(id, detail);
            return detail == null ? mapper.createObjectNode().put("id", id) : detail;
        } catch (RuntimeException ex) {
            log.warn("OSV detail request failed for {}", id, ex);
            return mapper.createObjectNode().put("id", id);
        }
    }

    private <T> T retry(java.util.function.Supplier<T> request, String operation) {
        RuntimeException last = null;
        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            try { return request.get(); }
            catch (RestClientException ex) {
                last = ex;
                if (attempt < MAX_ATTEMPTS) {
                    try { Thread.sleep(200L * attempt); }
                    catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        throw new OsvUnavailableException();
                    }
                }
            }
        }
        log.error("{} failed after retries", operation, last);
        throw new OsvUnavailableException();
    }

    public static class OsvUnavailableException extends RuntimeException {}
}
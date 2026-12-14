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

    /** Returns one result per dependency, enriched with full OSV vulnerability records. */
    public List<JsonNode> queryBatch(List<PomParserService.MavenDependency> dependencies) {
        List<JsonNode> results = new ArrayList<>(Collections.nCopies(dependencies.size(), null));
        List<Integer> queryIndexes = new ArrayList<>();
        List<Map<String, Object>> queries = new ArrayList<>();
        Map<Integer, LinkedHashSet<String>> idsByDependency = new HashMap<>();
        LinkedHashSet<String> uniqueIds = new LinkedHashSet<>();

        for (int i = 0; i < dependencies.size(); i++) {
            var dep = dependencies.get(i);
            if ("UNRESOLVED".equals(dep.version())) {
                results.set(i, mapper.createObjectNode().set("vulns", mapper.createArrayNode()));
            } else {
                queryIndexes.add(i);
                idsByDependency.put(i, new LinkedHashSet<>());
                queries.add(Map.of("package", Map.of("name", dep.groupId() + ":" + dep.artifactId(),
                        "ecosystem", "Maven"), "version", dep.version()));
            }
        }

        for (int start = 0; start < queries.size(); start += BATCH_SIZE) {
            int end = Math.min(start + BATCH_SIZE, queries.size());
            String pageToken = null;
            Set<String> seenTokens = new HashSet<>();
            do {
                Map<String, Object> body = new HashMap<>();
                body.put("queries", queries.subList(start, end));
                if (pageToken != null) body.put("page_token", pageToken);
                JsonNode page = retry(() -> client.post().uri("/v1/querybatch")
                        .contentType(MediaType.APPLICATION_JSON).body(body).retrieve().body(JsonNode.class),
                        "OSV querybatch");
                JsonNode batch = page == null ? null : page.path("results");
                for (int j = start; j < end; j++) {
                    int local = j - start;
                    int outputIndex = queryIndexes.get(j);
                    JsonNode queryResult = batch != null && local < batch.size()
                            ? batch.get(local) : mapper.createObjectNode();
                    JsonNode vulns = queryResult.path("vulns");
                    if (vulns.isArray()) {
                        for (JsonNode item : vulns) {
                            String id = item.path("id").asText("");
                            if (!id.isBlank()) {
                                idsByDependency.get(outputIndex).add(id);
                                uniqueIds.add(id);
                            }
                        }
                    }
                }
                String nextToken = page == null ? null : page.path("next_page_token").asText(null);
                if (nextToken == null || nextToken.isBlank() || !seenTokens.add(nextToken)) break;
                pageToken = nextToken;
            } while (true);
        }

        // Fetch each unique OSV record once, with a small bounded pool and per-scan cache.
        Map<String, JsonNode> detailCache = new ConcurrentHashMap<>();
        ExecutorService executor = Executors.newFixedThreadPool(DETAIL_CONCURRENCY);
        try {
            Map<String, CompletableFuture<JsonNode>> futures = new LinkedHashMap<>();
            for (String id : uniqueIds) {
                futures.put(id, CompletableFuture.supplyAsync(() -> fetchDetail(id, detailCache), executor));
            }
            for (int i = 0; i < dependencies.size(); i++) {
                if (results.get(i) != null) continue;
                var enriched = mapper.createArrayNode();
                for (String id : idsByDependency.get(i)) {
                    try {
                        enriched.add(futures.get(id).join());
                    } catch (CompletionException ex) {
                        log.warn("Unable to enrich OSV vulnerability {}; retaining ID only", id, ex.getCause());
                        enriched.add(mapper.createObjectNode().put("id", id));
                    }
                }
                results.set(i, mapper.createObjectNode().set("vulns", enriched));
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
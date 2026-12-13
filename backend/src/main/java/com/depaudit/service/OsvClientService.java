package com.depaudit.service;
import com.fasterxml.jackson.databind.*;import java.util.*;import org.slf4j.*;import org.springframework.beans.factory.annotation.Qualifier;import org.springframework.http.MediaType;import org.springframework.stereotype.Service;import org.springframework.web.client.*;
@Service public class OsvClientService {
 private static final Logger log=LoggerFactory.getLogger(OsvClientService.class);private final RestClient client;private final ObjectMapper mapper;
 public OsvClientService(@Qualifier("osvRestClient") RestClient client,ObjectMapper mapper){this.client=client;this.mapper=mapper;}
 public List<JsonNode> queryBatch(List<PomParserService.MavenDependency> deps){List<JsonNode> out=new ArrayList<>(Collections.nCopies(deps.size(),null));List<Integer> indexes=new ArrayList<>();List<Map<String,Object>> queries=new ArrayList<>();
 for(int i=0;i<deps.size();i++){var d=deps.get(i);if(!"UNRESOLVED".equals(d.version())){indexes.add(i);queries.add(Map.of("package",Map.of("name",d.groupId()+":"+d.artifactId(),"ecosystem","Maven"),"version",d.version()));}else out.set(i,mapper.createObjectNode());}
 for(int start=0;start<queries.size();start+=1000){int end=Math.min(start+1000,queries.size());JsonNode response=null;for(int attempt=0;attempt<3;attempt++){try{response=client.post().uri("/v1/querybatch").contentType(MediaType.APPLICATION_JSON).body(Map.of("queries",queries.subList(start,end))).retrieve().body(JsonNode.class);break;}catch(RestClientException ex){if(attempt==2){log.error("OSV querybatch failed",ex);throw new OsvUnavailableException();}try{Thread.sleep(200L*(attempt+1));}catch(InterruptedException ie){Thread.currentThread().interrupt();throw new OsvUnavailableException();}}}
 JsonNode results=response==null?null:response.path("results");for(int j=start;j<end;j++){int idx=indexes.get(j);int local=j-start;out.set(idx,results!=null&&local<results.size()?results.get(local):mapper.createObjectNode());}}
 return out;}
 public static class OsvUnavailableException extends RuntimeException{}
}
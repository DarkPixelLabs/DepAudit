package com.depaudit.entity;
import jakarta.persistence.*;import java.time.Instant;import java.util.*;import lombok.*;
@Entity @Table(name="scans") @Getter @Setter @NoArgsConstructor public class Scan {
 @Id @GeneratedValue(strategy=GenerationType.IDENTITY) private Long id;private String projectName;@Enumerated(EnumType.STRING)private Source source;private Instant createdAt;private int totalDependencies;private int vulnerableDependencies;
 @OneToMany(mappedBy="scan",cascade=CascadeType.ALL,orphanRemoval=true)private List<Dependency> dependencies=new ArrayList<>();
 public enum Source{UPLOAD,GITHUB}@PrePersist void prePersist(){if(createdAt==null)createdAt=Instant.now();}
}
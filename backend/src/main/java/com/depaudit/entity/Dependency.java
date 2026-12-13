package com.depaudit.entity;
import jakarta.persistence.*;import java.util.*;import lombok.*;
@Entity @Table(name="dependencies") @Getter @Setter @NoArgsConstructor public class Dependency {
 @Id @GeneratedValue(strategy=GenerationType.IDENTITY)private Long id;@ManyToOne(fetch=FetchType.LAZY)@JoinColumn(name="scan_id",nullable=false)private Scan scan;private String groupId;private String artifactId;private String version;@Enumerated(EnumType.STRING)private Status status;
 @OneToMany(mappedBy="dependency",cascade=CascadeType.ALL,orphanRemoval=true)private List<Vulnerability> vulnerabilities=new ArrayList<>();public enum Status{SAFE,VULNERABLE,UNRESOLVED}
}
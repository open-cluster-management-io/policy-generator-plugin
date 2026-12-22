// Package types defines configuration types for the policy generator plugin.
//
// Copyright Contributors to the Open Cluster Management project
package types

import (
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type HubTemplateOptions struct {
	// ServiceAccountName is the service account, in the policy namespace, used for every hub
	// template lookup. It must be allowed to list and watch any object those templates read.
	// When empty, lookups stay limited to namespaced objects in the policy namespace and to the
	// ManagedCluster associated with the propagated policy.
	ServiceAccountName string `json:"serviceAccountName,omitempty" yaml:"serviceAccountName,omitempty"`
}

// CustomMessage sets the compliance messages emitted by a configuration policy. Each field is
// a Go template selected from the current compliance. See the ConfigurationPolicy API
// documentation for the template data.
type CustomMessage struct {
	Compliant    string `json:"compliant,omitempty"    yaml:"compliant,omitempty"`
	NonCompliant string `json:"noncompliant,omitempty" yaml:"noncompliant,omitempty"`
}

//nolint:lll // struct tags are aligned for readability
type PolicyOptions struct {
	// Categories is an optional list written to the
	// policy.open-cluster-management.io/categories annotation. It defaults to
	// ["CM Configuration Management"].
	Categories []string `json:"categories,omitempty" yaml:"categories,omitempty"`
	// Controls is an optional list written to the
	// policy.open-cluster-management.io/controls annotation. It defaults to
	// ["CM-2 Baseline Configuration"].
	Controls []string `json:"controls,omitempty" yaml:"controls,omitempty"`
	// CopyPolicyMetadata copies the policy's labels and annotations onto the replicated
	// policy when true (the default). When false, only policy-framework labels and
	// annotations are copied.
	CopyPolicyMetadata bool `json:"copyPolicyMetadata,omitempty" yaml:"copyPolicyMetadata,omitempty"`
	// Dependencies lists objects that must reach a compliance state before this policy is
	// applied. It cannot be set when OrderPolicies is true.
	Dependencies []PolicyDependency `json:"dependencies,omitempty" yaml:"dependencies,omitempty"`
	// Description is the description of the policy to create.
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	// ExtraDependencies lists objects that must reach a compliance state before this policy
	// is applied. They are added to each policy template, such as a ConfigurationPolicy,
	// separately from Dependencies. It cannot be set when OrderManifests is true.
	ExtraDependencies []PolicyDependency `json:"extraDependencies,omitempty" yaml:"extraDependencies,omitempty"`
	// Placement configures where the policies are placed. It defaults to a placement that
	// matches all clusters.
	Placement PlacementConfig `json:"placement,omitzero" yaml:"placement,omitempty"`
	// EnforcementPlacement configures the selective enforcement binding. When set, the
	// generator creates a second Placement and PlacementBinding with subFilter "restricted"
	// and bindingOverrides.remediationAction "enforce". It is unset by default.
	EnforcementPlacement PlacementConfig `json:"enforcementPlacement,omitzero" yaml:"enforcementPlacement,omitempty"`
	// Standards is an optional list written to the
	// policy.open-cluster-management.io/standards annotation. It defaults to
	// ["NIST SP 800-53"].
	Standards []string `json:"standards,omitempty" yaml:"standards,omitempty"`
	// ConsolidateManifests generates one configuration policy for every manifest in the
	// policy when true (the default). When false, each manifest gets its own configuration
	// policy.
	ConsolidateManifests bool `json:"consolidateManifests,omitempty" yaml:"consolidateManifests,omitempty"`
	// OrderManifests adds extraDependencies so policy templates apply in the order their
	// manifests are listed. It cannot be used when ConsolidateManifests is true, or together
	// with ExtraDependencies.
	OrderManifests bool `json:"orderManifests,omitempty" yaml:"orderManifests,omitempty"`
	// Disabled controls whether the policy is propagated. A disabled policy is not copied to
	// managed clusters and reports no status.
	Disabled bool `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	// IgnorePending treats the policy as compliant while it waits for dependencies to reach
	// the requested states. It defaults to false.
	IgnorePending bool `json:"ignorePending,omitempty" yaml:"ignorePending,omitempty"`
	// InformGatekeeperPolicies is deprecated. Set it to false to use Gatekeeper manifests
	// directly, without wrapping them in a ConfigurationPolicy.
	//
	// When the policy references a Gatekeeper manifest, a true value (the default) generates
	// an extra configuration policy so Open Cluster Management receives Gatekeeper violations.
	InformGatekeeperPolicies bool `json:"informGatekeeperPolicies,omitempty" yaml:"informGatekeeperPolicies,omitempty"`
	// InformKyvernoPolicies generates an extra configuration policy when the policy references
	// a Kyverno manifest, so Open Cluster Management receives Kyverno violations. It defaults
	// to true.
	InformKyvernoPolicies bool `json:"informKyvernoPolicies,omitempty" yaml:"informKyvernoPolicies,omitempty"`
	// GeneratePolicyPlacement generates placement manifests for policies. Generation is skipped
	// for policies that belong to a policy set. Set this to false to skip placement generation
	// for policies that are not in a set. It defaults to true.
	GeneratePolicyPlacement bool `json:"generatePolicyPlacement,omitempty" yaml:"generatePolicyPlacement,omitempty"`
	// GeneratePolicyEnforcementPlacement generates the selective enforcement Placement and
	// PlacementBinding when EnforcementPlacement is set. Generation is skipped for policies in
	// a policy set. It is independent of GeneratePolicyPlacement and defaults to true.
	GeneratePolicyEnforcementPlacement bool `json:"generatePolicyEnforcementPlacement,omitempty" yaml:"generatePolicyEnforcementPlacement,omitempty"`
	// GeneratePlacementWhenInSet also generates the policy placement when the policy belongs to
	// a policy set. The policy is then deployed by both its own placement and the policy set
	// placement, including an optional selective enforcement placement. It defaults to false.
	GeneratePlacementWhenInSet bool `json:"generatePlacementWhenInSet,omitempty" yaml:"generatePlacementWhenInSet,omitempty"`
	// PolicySets lists policy sets this policy joins. Define the sets in the policy set list.
	// A policy in a set does not get its own placement binding, because the set has one. Set
	// GeneratePlacementWhenInSet to override that.
	PolicySets []string `json:"policySets,omitempty" yaml:"policySets,omitempty"`
	// PolicyAnnotations are copied to metadata.annotations. Defaults apply to every policy
	// unless a policy sets its own annotations, which replace the defaults.
	PolicyAnnotations map[string]string `json:"policyAnnotations,omitempty" yaml:"policyAnnotations,omitempty"`
	// PolicyLabels are copied to metadata.labels. Defaults apply to every policy unless a
	// policy sets its own labels.
	PolicyLabels map[string]string `json:"policyLabels,omitempty" yaml:"policyLabels,omitempty"`
	// ConfigurationPolicyAnnotations are set on generated configuration policies. For example,
	// {"policy.open-cluster-management.io/disable-templates": "true"} disables templating.
	// It defaults to an empty set.
	ConfigurationPolicyAnnotations map[string]string `json:"configurationPolicyAnnotations,omitempty" yaml:"configurationPolicyAnnotations,omitempty"`
	// HubTemplateOptions changes the default behavior of hub templates.
	HubTemplateOptions HubTemplateOptions `json:"hubTemplateOptions,omitzero" yaml:"hubTemplateOptions,omitempty"`
}

//nolint:lll // struct tags are aligned for readability
type PolicySetOptions struct {
	// Placement configures where policy sets are placed. It defaults to a placement that matches
	// all clusters. When Placement.Name is empty, consolidation falls back to the policy default
	// placement name if that name is set.
	Placement PlacementConfig `json:"placement,omitzero" yaml:"placement,omitempty"`
	// EnforcementPlacement configures selective enforcement for policy sets. It is unset by
	// default. When EnforcementPlacement.Name is empty, consolidation falls back to the policy
	// default enforcement placement name if that name is set.
	EnforcementPlacement PlacementConfig `json:"enforcementPlacement,omitzero" yaml:"enforcementPlacement,omitempty"`
	// GeneratePolicySetPlacement generates placement manifests for policy sets. It defaults
	// to true.
	GeneratePolicySetPlacement bool `json:"generatePolicySetPlacement,omitempty" yaml:"generatePolicySetPlacement,omitempty"`
	// GeneratePolicySetEnforcementPlacement generates the selective enforcement Placement and
	// PlacementBinding for policy sets when EnforcementPlacement is set. It is independent of
	// GeneratePolicySetPlacement and defaults to true.
	GeneratePolicySetEnforcementPlacement bool `json:"generatePolicySetEnforcementPlacement,omitempty" yaml:"generatePolicySetEnforcementPlacement,omitempty"`
}

type ConfigurationPolicyOptions struct {
	// RemediationAction is the action for each configuration policy: "inform" or "enforce".
	// It defaults to "inform".
	RemediationAction string `json:"remediationAction,omitempty" yaml:"remediationAction,omitempty"`
	// Severity is the severity of a policy violation. It defaults to "low".
	Severity string `json:"severity,omitempty" yaml:"severity,omitempty"`
	// ComplianceType controls how the policy controller compares a manifest with objects on the
	// cluster: "musthave", "mustonlyhave", or "mustnothave". It defaults to "musthave".
	ComplianceType string `json:"complianceType,omitempty" yaml:"complianceType,omitempty"`
	// MetadataComplianceType overrides ComplianceType when comparing a manifest's metadata:
	// "musthave" or "mustonlyhave". It is unset by default, which does not override metadata.
	MetadataComplianceType string `json:"metadataComplianceType,omitempty" yaml:"metadataComplianceType,omitempty"`
	// EvaluationInterval configures how long to wait before reevaluating a configuration policy.
	// The default is "watch", which uses Kubernetes API watches instead of polling. The policy
	// may still be evaluated when its spec changes or when its selected namespaces change.
	EvaluationInterval EvaluationInterval `json:"evaluationInterval,omitzero" yaml:"evaluationInterval,omitempty"`
	// NamespaceSelector chooses which namespaces to check for the manifest. It is unnecessary
	// when the manifest already names a namespace. It defaults to no selectors.
	NamespaceSelector NamespaceSelector `json:"namespaceSelector,omitzero" yaml:"namespaceSelector,omitempty"`
	// PruneObjectBehavior controls whether objects the policy creates or monitors are deleted
	// with the policy. Pruning runs only when the remediation action is "enforce". Values include
	// "DeleteIfCreated", "DeleteAll", and "None". Unset is equivalent to "None".
	PruneObjectBehavior string `json:"pruneObjectBehavior,omitempty" yaml:"pruneObjectBehavior,omitempty"`
	// RecordDiff controls whether the difference between the cluster object and objectDefinition
	// is recorded, and where. "InStatus" records it on the policy status, "Log" logs it in the
	// config-policy-controller pod, and "None" records nothing. Sensitive kinds such as ConfigMap,
	// OAuthAccessToken, OAuthAuthorizeTokens, Route, and Secret, and templated object definitions
	// that reference sensitive data, default to "None". Other kinds default to "InStatus".
	RecordDiff string `json:"recordDiff,omitempty" yaml:"recordDiff,omitempty"`
	// RecreateOption controls whether an object is deleted and recreated when an update is
	// required. "IfRequired" recreates it to change an immutable field. "Always" recreates it
	// whenever a mismatch is detected. It has no effect when remediation is "inform", and
	// "IfRequired" has no effect on clusters without dry-run update support. It defaults to "None".
	RecreateOption string `json:"recreateOption,omitempty" yaml:"recreateOption,omitempty"`
	// CustomMessage configures the compliance messages emitted by the configuration policy.
	CustomMessage CustomMessage `json:"customMessage,omitzero" yaml:"customMessage,omitempty"`
	// ObjectSelector selects objects named by the object definition. It is ignored when the
	// object definition already sets an object name.
	ObjectSelector LabelSelector `json:"objectSelector,omitzero" yaml:"objectSelector,omitempty"`
}

//nolint:lll // struct tags are aligned for readability
type GatekeeperOptions struct {
	// GatekeeperEnforcementAction overrides spec.enforcementAction on a Gatekeeper constraint.
	// Other manifests ignore it. When empty, spec.enforcementAction is left unchanged.
	GatekeeperEnforcementAction string `json:"gatekeeperEnforcementAction,omitempty" yaml:"gatekeeperEnforcementAction,omitempty"`
}

type Manifest struct {
	ConfigurationPolicyOptions `json:",inline" yaml:",inline"`
	GatekeeperOptions          `json:",inline" yaml:",inline"`
	// Patches are Kustomize patches applied to the manifest at Path. A directory that contains
	// a Kustomize manifest is a supported alternative. When Path has multiple manifests, each
	// patch must set apiVersion, kind, metadata.name, and metadata.namespace (when the resource
	// is namespaced) so Kustomize can choose the manifest.
	Patches []map[string]any `json:"patches,omitempty" yaml:"patches,omitempty"`
	// Path is a file or flat directory of manifests, relative to the kustomization.yaml file.
	// It must stay inside that file's directory; subdirectories are allowed. A subdirectory
	// with its own kustomization.yaml is rendered with Kustomize, and loose YAML files beside
	// that file are not read. Required.
	//
	// Supported manifests are:
	//  1. Non-root policy manifests whose kind has a "Policy" suffix, such as CertificatePolicy.
	//     Patches are applied and the object is added directly to policy-templates.
	//  2. Manifests that contain only object-templates-raw or object-templates. That value is
	//     copied into a generated ConfigurationPolicy without further changes.
	//  3. Everything else is wrapped in a generated ConfigurationPolicy.
	Path string `json:"path" jsonschema:"minLength=1" yaml:"path"`
	// ExtraDependencies lists objects that must reach a compliance state before this manifest's
	// policy template is applied. It cannot be set when manifests are consolidated.
	ExtraDependencies []PolicyDependency `json:"extraDependencies,omitempty" yaml:"extraDependencies,omitempty"`
	// IgnorePending treats this manifest's policy template as compliant while its dependencies
	// are still pending. It cannot be set when manifests are consolidated.
	IgnorePending bool `json:"ignorePending,omitempty" yaml:"ignorePending,omitempty"`
	// OpenAPI is the schema used to merge Patches. It is useful for non-Kubernetes custom
	// resources whose lists must be merged by schema rather than by Kubernetes defaults.
	OpenAPI Filepath `json:"openapi,omitzero" yaml:"openapi,omitempty"`
	// Name is the ConfigurationPolicy name when manifests are not consolidated. An index is
	// appended when Path contains multiple manifests. When manifests are consolidated and several
	// paths set Name, the first manifest name is used for all of them.
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
}

// Filepath points at a file used while generating policies.
type Filepath struct {
	// Path is the path of the OpenAPI schema used when applying patches.
	Path string `json:"path,omitempty" yaml:"path,omitempty"`
}

//nolint:lll // struct tags are aligned for readability
type LabelSelector struct {
	MatchLabels      *map[string]string                 `json:"matchLabels,omitempty"      yaml:"matchLabels,omitempty"`
	MatchExpressions *[]metav1.LabelSelectorRequirement `json:"matchExpressions,omitempty" yaml:"matchExpressions,omitempty"`
}

func (s LabelSelector) IsUnset() bool {
	return s.MatchExpressions == nil && s.MatchLabels == nil
}

type NamespaceSelector struct {
	LabelSelector `json:",inline"           yaml:",inline"`
	Exclude       []string `json:"exclude,omitempty" yaml:"exclude,omitempty"`
	Include       []string `json:"include,omitempty" yaml:"include,omitempty"`
}

// String returns a string representation of the NamespaceSelector.
func (t NamespaceSelector) String() string {
	fmtSelectorStr := "{include:%s,exclude:%s,matchLabels:%+v,matchExpressions:%+v}"
	if t.IsUnset() {
		return fmt.Sprintf(fmtSelectorStr, t.Include, t.Exclude, nil, nil)
	}

	if t.MatchLabels == nil {
		return fmt.Sprintf(fmtSelectorStr, t.Include, t.Exclude, nil, *t.MatchExpressions)
	}

	if t.MatchExpressions == nil {
		return fmt.Sprintf(fmtSelectorStr, t.Include, t.Exclude, *t.MatchLabels, nil)
	}

	return fmt.Sprintf(fmtSelectorStr, t.Include, t.Exclude, *t.MatchLabels, *t.MatchExpressions)
}

// PlacementConfig selects clusters for a policy or policy set, or reuses a Placement that
// already exists.
type PlacementConfig struct {
	// LabelSelector selects clusters for a generated Placement. Use key:value pairs or a full
	// label selector. See PlacementPath to reuse a placement file instead. For example:
	//
	//	labelSelector:
	//	  matchExpressions:
	//	    - key: provider
	//	      operator: NotIn
	//	      values:
	//	       - "cloud"
	LabelSelector map[string]any `json:"labelSelector,omitempty" yaml:"labelSelector,omitempty"`
	// Name consolidates generated placements that use the same cluster selector. For a selective
	// enforcement placement, a name alone does not enable generation; also set LabelSelector.
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
	// PlacementPath reuses a placement manifest. The path is relative to the kustomization.yaml
	// file. When set as a default, that placement is used for every policy. See LabelSelector to
	// generate a new Placement instead.
	PlacementPath string `json:"placementPath,omitempty" yaml:"placementPath,omitempty"`
	// PlacementName uses a Placement that already exists in the policy namespace. The
	// administrator must create that Placement. The generator skips creating one, and still
	// creates the PlacementBinding.
	PlacementName string `json:"placementName,omitempty" yaml:"placementName,omitempty"`
}

// EvaluationInterval is how long a configuration policy waits before it is evaluated again.
type EvaluationInterval struct {
	// Compliant is the wait after the policy becomes compliant. It is a duration such as
	// "1h25m3s", or "never" to stop evaluating once the policy is compliant. It defaults to
	// "watch".
	Compliant string `json:"compliant,omitempty" yaml:"compliant,omitempty"`
	// NonCompliant is the wait after the policy becomes noncompliant. It accepts the same
	// duration, "never", and "watch" values as Compliant. It defaults to "watch".
	NonCompliant string `json:"noncompliant,omitempty" yaml:"noncompliant,omitempty"`
}

// PolicyConfig represents a policy entry in the PolicyGenerator configuration.
type PolicyConfig struct {
	PolicyOptions              `json:",inline" yaml:",inline"`
	ConfigurationPolicyOptions `json:",inline" yaml:",inline"`
	GatekeeperOptions          `json:",inline" yaml:",inline"`
	// Name is the name of the policy to create. Required.
	Name string `json:"name" jsonschema:"minLength=1" yaml:"name"`
	// Manifests is the required list of Kubernetes manifests to include in the policy.
	// Each entry is a struct so it can carry extra configuration such as patches.
	Manifests []Manifest `json:"manifests" jsonschema:"minItems=1" yaml:"manifests"`
}

type PolicyDefaults struct {
	PolicyOptions              `json:",inline" yaml:",inline"`
	ConfigurationPolicyOptions `json:",inline" yaml:",inline"`
	GatekeeperOptions          `json:",inline" yaml:",inline"`
	// Namespace is the namespace of every generated policy. Required. Policies cannot override it.
	Namespace string `json:"namespace" jsonschema:"minLength=1" yaml:"namespace"`
	// OrderPolicies applies policies in the order they are listed. It defaults to false, which
	// applies every policy at the same time. It cannot be set together with Dependencies.
	OrderPolicies bool `json:"orderPolicies,omitempty" yaml:"orderPolicies,omitempty"`
}

type PolicySetConfig struct {
	// Name is the name of the policy set to create. Required.
	Name string `json:"name" jsonschema:"minLength=1" yaml:"name"`
	// Description is the description of the policy set to create.
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	// Policies lists the policies to include. When a policy also names this set, or
	// PolicyDefaults lists it, the names are merged.
	Policies         []string `json:"policies,omitempty" yaml:"policies,omitempty"`
	PolicySetOptions `json:",inline"            yaml:",inline"`
}

type PolicySetDefaults struct {
	PolicySetOptions `json:",inline" yaml:",inline"`
}

// PolicyDependency is an object that must reach a compliance state before a policy or policy
// template is applied.
type PolicyDependency struct {
	// APIVersion is the API version of the object. It defaults to
	// "policy.open-cluster-management.io/v1".
	APIVersion string `json:"apiVersion,omitempty" yaml:"apiVersion,omitempty"`
	// Compliance is the state the object must be in. It defaults to "Compliant".
	Compliance string `json:"compliance,omitempty" yaml:"compliance,omitempty"`
	// Kind is the kind of the object. It defaults to "Policy", and can also name a kind such
	// as ConfigurationPolicy.
	Kind string `json:"kind,omitempty" yaml:"kind,omitempty"`
	// Name is the name of the object being depended on. Required.
	Name string `json:"name" yaml:"name"`
	// Namespace is the namespace of the object. It defaults to the namespace of the policies
	// created by this generator.
	Namespace string `json:"namespace,omitempty" yaml:"namespace,omitempty"`
}

// PlacementBindingDefaults names the PlacementBindings created for consolidated policies.
type PlacementBindingDefaults struct {
	// Name is an explicit PlacementBinding name. When empty, the generator builds the name.
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
	// EnforcementName is an explicit PlacementBinding name for selective enforcement bindings.
	// When empty, the generator builds the name.
	EnforcementName string `json:"enforcementName,omitempty" yaml:"enforcementName,omitempty"`
}

// Metadata identifies a PolicyGenerator configuration.
type Metadata struct {
	// Name uniquely identifies the configuration file. Required.
	Name        string            `json:"name"                  jsonschema:"minLength=1"     yaml:"name"`
	Annotations map[string]string `json:"annotations,omitempty" yaml:"annotations,omitempty"`
}

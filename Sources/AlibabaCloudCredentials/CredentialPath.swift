import Foundation

/// Credential path codes for the SDK User-Agent `cp` field.
///
/// Sources: `p` caller parameters, `e` environment variables, `j` JVM system
/// properties, `s` SDK profile, `c` CLI profile, `i` instance metadata, `o` OIDC
/// file, `k` RSA private key file, `h` HTTP credentials URI, `x` external
/// process, `m` mixed material, `u` unknown. Actions: `f` instance role,
/// `w` OIDC exchange, `r` AssumeRole, `l` CloudSSO, `v` OAuth, `q` RSA session
/// key, `g` opaque upstream. Types: `a` AK/SK, `t` STS, `b` Bearer, `d` ID
/// token, `oi` OIDC identity token, `y` RSA key pair.
enum CredentialPath {
    // Sources
    static let sourceParams = "p"
    static let sourceEnv = "e"
    static let sourceSystem = "j"
    static let sourceSDK = "s"
    static let sourceCLI = "c"
    static let sourceInstance = "i"
    static let sourceOIDCFile = "o"
    static let sourceRSAFile = "k"
    static let sourceURI = "h"
    static let sourceExternal = "x"
    static let sourceMaterial = "m"
    static let sourceUnknown = "u"

    // Actions
    static let actionInstanceRole = "f"
    static let actionOIDC = "w"
    static let actionAssumeRole = "r"
    static let actionCloudSSO = "l"
    static let actionOAuth = "v"
    static let actionRSA = "q"
    static let actionOpaque = "g"

    // Types
    static let typeAK = "a"
    static let typeSTS = "t"
    static let typeBearer = "b"
    static let typeIDToken = "d"
    static let typeOIDCIdentity = "oi"
    static let typeRSA = "y"
    static let typeUnknown = "z"

    /// `i,f,t`: the ECS instance role minted the final STS credential.
    static let instanceRolePath = sourceInstance + "," + actionInstanceRole + "," + typeSTS
    /// `h,t`: the credentials URI returned an STS credential.
    static let uriPath = sourceURI + "," + typeSTS
    /// `x,t`: an external process returned an STS credential.
    static let externalPath = sourceExternal + "," + typeSTS
    /// `p,l,t`: CloudSSO exchanged caller parameters for an STS credential.
    static let cloudSSOPath = sourceParams + "," + actionCloudSSO + "," + typeSTS
    /// `p,v,t`: OAuth exchanged caller parameters for an STS credential.
    static let oauthPath = sourceParams + "," + actionOAuth + "," + typeSTS
    /// `p,q,a`: an RSA private key signed a session-key request for a key pair.
    static let rsaKeyPairPath = sourceParams + "," + actionRSA + "," + typeAK
    /// `n`: the request carries no credential.
    static let anonymousPath = "n"

    static func sourceMatched(_ token: String) -> Bool {
        switch token {
        case sourceParams, sourceEnv, sourceSystem, sourceSDK, sourceCLI,
             sourceInstance, sourceOIDCFile, sourceRSAFile, sourceURI,
             sourceExternal, sourceMaterial, sourceUnknown:
            return true
        default:
            return false
        }
    }

    /// Reports where the material fields came from when a provider accepts both
    /// explicit parameters and environment fallbacks.
    static func materialSource(explicit: Int, env: Int) -> String {
        if env == 0 {
            return sourceParams
        }
        if explicit == 0 {
            return sourceEnv
        }
        return sourceMaterial
    }

    /// Reports the final material type this credential snapshot represents.
    /// Only AK/SK and STS are represented by `Credentials`.
    static func materialType(securityToken: String) -> String {
        return securityToken.isEmpty ? typeAK : typeSTS
    }

    /// Ordered path for material that was read from explicit parameters, the
    /// environment, or a mix of both, e.g. `e,a` or `m,t`.
    static func materialPath(explicit: Int, env: Int, securityToken: String) -> String {
        return materialSource(explicit: explicit, env: env) + "," + materialType(securityToken: securityToken)
    }

    /// Replaces the source of an inner path with the outer source, keeping the
    /// observed material and actions intact. It is used when a profile provider
    /// drills into another provider: the profile is the real origin of the
    /// material even though the inner provider read it.
    static func rewriteSource(_ path: String, source: String) -> String {
        if path.isEmpty {
            return ""
        }
        var tokens = path.components(separatedBy: ",")
        if let first = tokens.first, sourceMatched(first) {
            tokens[0] = source
            return tokens.joined(separator: ",")
        }
        return source + "," + path
    }

    /// Resolves the path for a profile wrapper whose inner provider did not
    /// report one.
    static func fromProfile(_ innerPath: String, source: String, securityToken: String) -> String {
        if innerPath.isEmpty {
            return source + "," + materialType(securityToken: securityToken)
        }
        if innerPath.hasPrefix(sourceParams + ",") {
            return source + innerPath.dropFirst(sourceParams.count)
        }
        return innerPath
    }

    /// Appends one action and the final credential type to an already ordered
    /// path, preserving duplicates.
    static func appendAction(_ path: String, action: String, typeCode: String) -> String {
        let base = path.isEmpty ? sourceUnknown : path
        return base + "," + action + "," + typeCode
    }

    /// Static AK/STS material resolved from explicit parameters with an
    /// environment fallback, plus the path describing where it came from.
    struct StaticMaterial {
        let accessKeyId: String
        let accessKeySecret: String
        let securityToken: String
        let credentialPath: String
    }

    /// Resolves static AK/STS material field by field. Every field supplied by
    /// the caller counts as explicit; every field taken from the environment
    /// counts as environment material, so a mixed snapshot reports `m`.
    /// `resolveSecurityToken` is disabled for plain AK credentials, whose path
    /// must not be influenced by an unrelated environment token.
    static func resolveStaticMaterial(
        accessKeyId: String?,
        accessKeySecret: String?,
        securityToken: String?,
        requireSecurityToken: Bool = false,
        resolveSecurityToken: Bool = true,
        env: [String: String] = ProcessInfo.processInfo.environment
    ) throws -> StaticMaterial {
        var explicit = 0
        var inherited = 0

        func pick(_ explicitValue: String?, _ name: String, _ required: Bool) throws -> String {
            if let value = explicitValue, !value.isEmpty {
                explicit += 1
                return value
            }
            let value = env[name] ?? ""
            if !value.isEmpty {
                inherited += 1
                return value
            }
            if required {
                throw CredentialException.EmptyOrNil(
                    requireSecurityToken
                        ? "accessKeyId, accessKeySecret or securityToken cannot be empty."
                        : "accessKeyId or accessKeySecret cannot be empty."
                )
            }
            return ""
        }

        let id = try pick(accessKeyId, "ALIBABA_CLOUD_ACCESS_KEY_ID", true)
        let secret = try pick(accessKeySecret, "ALIBABA_CLOUD_ACCESS_KEY_SECRET", true)
        let token = resolveSecurityToken
            ? try pick(securityToken, "ALIBABA_CLOUD_SECURITY_TOKEN", requireSecurityToken)
            : ""
        return StaticMaterial(
            accessKeyId: id,
            accessKeySecret: secret,
            securityToken: token,
            credentialPath: materialPath(explicit: explicit, env: inherited, securityToken: token)
        )
    }
}

import Foundation

open class Client {
    private var credential: Credential?
    private var provider: CredentialsProvider?
    private var config: Config
    private let usesConfiguredType: Bool
    public var _headers: [String: String]?

    public init(_ config: Config) {
        self.config = config
        self.usesConfiguredType = true
        self.credential = initCredential()
    }

    /// Composable entry: acquire credentials from a provider chain (for example
    /// a RAM role assumed with another provider's snapshot) instead of a Config.
    /// The Config initializer keeps its existing behavior.
    public init(_ provider: CredentialsProvider) {
        self.config = Config()
        self.usesConfiguredType = false
        self.provider = provider
        self.credential = nil
    }

    public func getCredential() async throws -> Credential? {
        let credentialsType: String = self.config.type ?? ""
        let resolved: Credential?
        switch (credentialsType) {
        case CredentialType.AccessKey.rawValue:
            let material = try CredentialPath.resolveStaticMaterial(
                accessKeyId: self.config.accessKeyId,
                accessKeySecret: self.config.accessKeySecret,
                securityToken: nil,
                resolveSecurityToken: false
            )
            let credential = try AccessKeyCredential(material.accessKeyId, material.accessKeySecret)
            credential.credentialPath = material.credentialPath
            resolved = credential
        case CredentialType.STS.rawValue:
            let material = try CredentialPath.resolveStaticMaterial(
                accessKeyId: self.config.accessKeyId,
                accessKeySecret: self.config.accessKeySecret,
                securityToken: self.config.securityToken,
                requireSecurityToken: true
            )
            let credential = try StsCredential(material.accessKeyId, material.accessKeySecret, material.securityToken)
            credential.credentialPath = material.credentialPath
            resolved = credential
        case CredentialType.BearerToken.rawValue:
            resolved = try BearerTokenCredential(self.config.bearerToken!)
        default:
            resolved = try await resolveProvider(credentialsType).getCredential()
        }
        self.credential = resolved
        return resolved
    }

    /// The path reported by the latest acquisition snapshot, so callers can
    /// write it into the User-Agent without acquiring credentials again.
    public func getCredentialPath() -> String? {
        return self.credential?.getCredentialPath()
    }

    /// Providers cache their snapshot, so all field reads of one request share a
    /// single acquisition.
    private func resolveProvider(_ credentialsType: String) throws -> CredentialsProvider {
        if let provider = self.provider {
            return provider
        }
        let resolved: CredentialsProvider
        switch (credentialsType) {
        case CredentialType.EcsRamRole.rawValue:
            resolved = try EcsRamRoleCredentialProvider(config: self.config)
        case CredentialType.RamRoleArn.rawValue:
            resolved = try RamRoleArnCredentialProvider(config: self.config)
        case CredentialType.RsaKeyPair.rawValue:
            resolved = try RsaKeyPairCredentialProvider(config: self.config)
        case CredentialType.OIDCRoleArn.rawValue:
            resolved = try OIDCRoleArnCredentialProvider(config: self.config)
        case CredentialType.URLSTS.rawValue:
            resolved = try URICredentialProvider(config: self.config)
        default:
            throw CredentialException.UnsupportedCredentialType(credentialsType)
        }
        self.provider = resolved
        return resolved
    }

    private func initCredential() -> Credential? {
        let credentialsType: String = self.config.type ?? ""
        switch (credentialsType) {
        case CredentialType.AccessKey.rawValue:
            guard let accessKeyId = self.config.accessKeyId, !accessKeyId.isEmpty,
                  let accessKeySecret = self.config.accessKeySecret, !accessKeySecret.isEmpty else {
                return nil
            }
            return try? AccessKeyCredential(accessKeyId, accessKeySecret)
        case CredentialType.STS.rawValue:
            guard let accessKeyId = self.config.accessKeyId, !accessKeyId.isEmpty,
                  let accessKeySecret = self.config.accessKeySecret, !accessKeySecret.isEmpty,
                  let securityToken = self.config.securityToken, !securityToken.isEmpty else {
                return nil
            }
            return try? StsCredential(accessKeyId, accessKeySecret, securityToken)
        case CredentialType.BearerToken.rawValue:
            guard let bearerToken = self.config.bearerToken, !bearerToken.isEmpty else {
                return nil
            }
            return try? BearerTokenCredential(bearerToken)
        default:
            return nil
        }
    }
    
    public func getAccessKeyId() async throws -> String {
        self.credential = try await getCredential()!
        return self.credential?.getAccessKeyId() ?? ""
    }
    
    public func getAccessKeySecret() async throws -> String {
        self.credential = try await getCredential()!
        return self.credential?.getAccessKeySecret() ?? ""
    }
    
    public func getSecurityToken() async throws -> String {
        self.credential = try await getCredential()!
        return self.credential?.getSecurityToken() ?? ""
    }
    
    public func getBearerToken() -> String {
        return self.credential?.getBearerToken() ?? ""
    }
    
    public func getType() -> String {
        if !usesConfiguredType, let credential = self.credential {
            return credential.getType()
        }
        return self.config.type ?? ""
    }
}

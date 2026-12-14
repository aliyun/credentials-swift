import Foundation
import XCTest
@testable import AlibabaCloudCredentials

/// Covers the credential path contract: which source produced the material,
/// which actions followed and what the final credential type is. Paths travel
/// with the same acquisition snapshot as the material fields.
final class CredentialPathTests: XCTestCase {
    private let environmentKeys = [
        "ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_SECRET",
        "ALIBABA_CLOUD_SECURITY_TOKEN", "ALIBABA_CLOUD_ROLE_ARN",
        "ALIBABA_CLOUD_OIDC_PROVIDER_ARN", "ALIBABA_CLOUD_OIDC_TOKEN",
        "ALIBABA_CLOUD_OIDC_TOKEN_FILE", "ALIBABA_CLOUD_ROLE_SESSION_NAME",
        "ALIBABA_CLOUD_STS_REGION"
    ]
    private var savedEnvironment: [String: String] = [:]

    override func setUp() {
        super.setUp()
        for key in environmentKeys {
            savedEnvironment[key] = ProcessInfo.processInfo.environment[key]
            unsetenv(key)
        }
    }

    override func tearDown() {
        for key in environmentKeys {
            if let value = savedEnvironment[key] {
                setenv(key, value, 1)
            } else {
                unsetenv(key)
            }
        }
        super.tearDown()
    }

    private func setEnvironment(_ values: [String: String]) {
        for (key, value) in values {
            setenv(key, value, 1)
        }
    }

    private func oidcConfig(_ values: [String: Any] = [:]) -> Config {
        var config: [String: Any] = [
            "roleArn": "acs:ram::123:role/test",
            "oidcProviderArn": "acs:ram::123:oidc-provider/test",
            "roleSessionName": "session"
        ]
        config.merge(values) { _, new in new }
        return Config(config)
    }

    // MARK: Static AK/STS material sources

    func testParameterMaterialReportsParams() async throws {
        let accessKey = try await Client(Config([
            "type": "access_key", "accessKeyId": "id", "accessKeySecret": "secret"
        ])).getCredential()
        XCTAssertEqual(accessKey?.getCredentialPath(), "p,a")

        let sts = try await Client(Config([
            "type": "sts", "accessKeyId": "id", "accessKeySecret": "secret", "securityToken": "token"
        ])).getCredential()
        XCTAssertEqual(sts?.getCredentialPath(), "p,t")
    }

    func testBearerParameterReportsParams() async throws {
        let client = Client(Config(["type": "bearer", "bearerToken": "token"]))
        let credential = try await client.getCredential()
        XCTAssertEqual(credential?.getCredentialPath(), "p,b",
                       "a bearer token read from the direct config is a parameter source")
        XCTAssertEqual(client.getCredentialPath(), "p,b")
    }

    func testClientReportsPathOfTheSameSnapshotItSignedWith() async throws {
        let client = Client(Config([
            "type": "access_key", "accessKeyId": "id", "accessKeySecret": "secret"
        ]))
        let credential = try await client.getCredential()
        XCTAssertEqual(credential?.getCredentialPath(), "p,a")
        XCTAssertEqual(client.getCredentialPath(), "p,a",
                       "cp must report the acquisition that provided the signing material")
    }

    func testEnvironmentMaterialReportsEnv() async throws {
        setEnvironment([
            "ALIBABA_CLOUD_ACCESS_KEY_ID": "env-id",
            "ALIBABA_CLOUD_ACCESS_KEY_SECRET": "env-secret"
        ])
        let accessKey = try await Client(Config(["type": "access_key"])).getCredential()
        XCTAssertEqual(accessKey?.getAccessKeyId(), "env-id")
        XCTAssertEqual(accessKey?.getCredentialPath(), "e,a")

        setEnvironment(["ALIBABA_CLOUD_SECURITY_TOKEN": "env-token"])
        let sts = try await Client(Config(["type": "sts"])).getCredential()
        XCTAssertEqual(sts?.getSecurityToken(), "env-token")
        XCTAssertEqual(sts?.getCredentialPath(), "e,t")
    }

    func testMixedMaterialReportsMaterial() async throws {
        setEnvironment(["ALIBABA_CLOUD_ACCESS_KEY_SECRET": "env-secret"])
        let accessKey = try await Client(Config([
            "type": "access_key", "accessKeyId": "param-id"
        ])).getCredential()
        XCTAssertEqual(accessKey?.getAccessKeyId(), "param-id")
        XCTAssertEqual(accessKey?.getAccessKeySecret(), "env-secret")
        XCTAssertEqual(accessKey?.getCredentialPath(), "m,a")

        setEnvironment([
            "ALIBABA_CLOUD_ACCESS_KEY_SECRET": "env-secret",
            "ALIBABA_CLOUD_SECURITY_TOKEN": "env-token"
        ])
        let sts = try await Client(Config([
            "type": "sts", "accessKeyId": "param-id"
        ])).getCredential()
        XCTAssertEqual(sts?.getCredentialPath(), "m,t")
    }

    func testMissingMaterialStillFails() {
        XCTAssertThrowsError(try CredentialPath.resolveStaticMaterial(
            accessKeyId: nil, accessKeySecret: nil, securityToken: nil, env: [:]
        )) { error in
            guard case CredentialException.EmptyOrNil(let message) = error else {
                return XCTFail("Expected EmptyOrNil, got \(error)")
            }
            XCTAssertEqual(message, "accessKeyId or accessKeySecret cannot be empty.")
        }
        XCTAssertThrowsError(try CredentialPath.resolveStaticMaterial(
            accessKeyId: "id", accessKeySecret: "secret", securityToken: nil,
            requireSecurityToken: true, env: [:]
        )) { error in
            guard case CredentialException.EmptyOrNil(let message) = error else {
                return XCTFail("Expected EmptyOrNil, got \(error)")
            }
            XCTAssertEqual(message, "accessKeyId, accessKeySecret or securityToken cannot be empty.")
        }
    }

    func testClientPublishesSnapshotPath() async throws {
        let client = Client(Config([
            "type": "access_key", "accessKeyId": "id", "accessKeySecret": "secret"
        ]))
        XCTAssertNil(client.getCredentialPath())
        _ = try await client.getAccessKeyId()
        XCTAssertEqual(client.getCredentialPath(), "p,a")
    }

    // MARK: Fixed action paths

    func testInstanceAndURIPaths() {
        XCTAssertEqual(CredentialPath.instanceRolePath, "i,f,t")
        XCTAssertEqual(CredentialPath.uriPath, "h,t")
        XCTAssertEqual(CredentialPath.externalPath, "x,t")
        XCTAssertEqual(CredentialPath.cloudSSOPath, "p,l,t")
        XCTAssertEqual(CredentialPath.oauthPath, "p,v,t")
        XCTAssertEqual(CredentialPath.rsaKeyPairPath, "p,q,a")
        XCTAssertEqual(CredentialPath.anonymousPath, "n")
    }

    func testRsaKeyPairReportsFixedPath() throws {
        let provider = try RsaKeyPairCredentialProvider(config: Config([
            "publicKeyId": "key-id", "privateKeySecret": "key-secret"
        ]))
        XCTAssertEqual(provider.credentialPath, "p,q,a")
    }

    // MARK: OIDC token sources keep the exchange action

    func testOIDCParameterTokenPath() throws {
        let provider = try OIDCRoleArnCredentialProvider(config: oidcConfig(["oidcToken": "jwt"]))
        XCTAssertEqual(provider.credentialPath, "p,w,t")
    }

    func testOIDCEnvironmentTokenPath() throws {
        setEnvironment(["ALIBABA_CLOUD_OIDC_TOKEN": "jwt"])
        let provider = try OIDCRoleArnCredentialProvider(config: oidcConfig())
        XCTAssertEqual(provider.credentialPath, "e,w,t")
    }

    func testOIDCParameterTokenFilePath() throws {
        let provider = try OIDCRoleArnCredentialProvider(config: oidcConfig(["oidcTokenFilePath": "/tmp/token"]))
        XCTAssertEqual(provider.credentialPath, "p,o,w,t")
    }

    func testOIDCEnvironmentTokenFilePath() throws {
        setEnvironment(["ALIBABA_CLOUD_OIDC_TOKEN_FILE": "/tmp/token"])
        let provider = try OIDCRoleArnCredentialProvider(config: oidcConfig())
        XCTAssertEqual(provider.credentialPath, "e,o,w,t")
    }

    func testOIDCExchangeKeepsActionOnSnapshot() throws {
        let provider = try OIDCRoleArnCredentialProvider(config: oidcConfig(["oidcTokenFilePath": "/tmp/token"]))
        let credential = try provider.parseOIDCCredentials(from: [
            "Credentials": [
                "AccessKeyId": "id", "AccessKeySecret": "secret",
                "SecurityToken": "token", "Expiration": "2099-01-01T00:00:00Z"
            ] as AnyObject
        ])
        XCTAssertEqual(credential.getCredentialPath(), "p,o,w,t")
        XCTAssertEqual(credential.getType(), "sts")
    }

    // MARK: AssumeRole appends and preserves the inner path

    func testRamRoleArnAppendsAssumeRole() throws {
        var config = Config(["accessKeyId": "id", "accessKeySecret": "secret", "roleArn": "role"])
        XCTAssertEqual(try RamRoleArnCredentialProvider(config: config).credentialPath, "p,a,r,t")

        config = Config([
            "accessKeyId": "id", "accessKeySecret": "secret",
            "securityToken": "token", "roleArn": "role"
        ])
        XCTAssertEqual(try RamRoleArnCredentialProvider(config: config).credentialPath, "p,t,r,t")
    }

    func testRamRoleArnEnvironmentMaterial() throws {
        setEnvironment([
            "ALIBABA_CLOUD_ACCESS_KEY_ID": "env-id",
            "ALIBABA_CLOUD_ACCESS_KEY_SECRET": "env-secret"
        ])
        XCTAssertEqual(try RamRoleArnCredentialProvider(config: Config(["roleArn": "role"])).credentialPath,
                       "e,a,r,t")

        setEnvironment(["ALIBABA_CLOUD_SECURITY_TOKEN": "env-token"])
        XCTAssertEqual(try RamRoleArnCredentialProvider(config: Config(["roleArn": "role"])).credentialPath,
                       "e,t,r,t")
    }

    func testRamRoleArnMixedMaterial() throws {
        setEnvironment(["ALIBABA_CLOUD_ACCESS_KEY_SECRET": "env-secret"])
        let provider = try RamRoleArnCredentialProvider(config: Config([
            "accessKeyId": "param-id", "roleArn": "role"
        ]))
        XCTAssertEqual(provider.credentialPath, "m,a,r,t")
    }

    func testRamRoleArnRejectsMissingMaterial() {
        XCTAssertThrowsError(try RamRoleArnCredentialProvider(config: Config(["roleArn": "role"]))) { error in
            guard case CredentialException.EmptyOrNil(let message) = error else {
                return XCTFail("Expected EmptyOrNil, got \(error)")
            }
            XCTAssertEqual(message, "accessKeyId or accessKeySecret cannot be empty.")
        }
    }

    func testNestedAssumeRoleKeepsDuplicates() {
        XCTAssertEqual(
            CredentialPath.appendAction("e,a,r,t", action: CredentialPath.actionAssumeRole, typeCode: CredentialPath.typeSTS),
            "e,a,r,t,r,t"
        )
        XCTAssertEqual(
            CredentialPath.appendAction("", action: CredentialPath.actionAssumeRole, typeCode: CredentialPath.typeSTS),
            "u,r,t"
        )
    }

    // MARK: Profile wrappers rewrite the source and keep the chain

    func testCLIProfileRewriteFallsBackToMaterialType() {
        XCTAssertEqual(CredentialPath.fromProfile("", source: CredentialPath.sourceCLI, securityToken: ""), "c,a")
        XCTAssertEqual(CredentialPath.fromProfile("", source: CredentialPath.sourceCLI, securityToken: "token"), "c,t")
        XCTAssertEqual(
            CredentialPath.fromProfile("e,a,r,t", source: CredentialPath.sourceCLI, securityToken: "token"),
            "e,a,r,t"
        )
        XCTAssertEqual(
            CredentialPath.appendAction(
                CredentialPath.fromProfile("e,a,r,t", source: CredentialPath.sourceCLI, securityToken: "token"),
                action: CredentialPath.actionAssumeRole,
                typeCode: CredentialPath.typeSTS
            ),
            "e,a,r,t,r,t"
        )
    }

    func testSDKProfileRewrite() {
        XCTAssertEqual(CredentialPath.fromProfile("", source: CredentialPath.sourceSDK, securityToken: ""), "s,a")
        XCTAssertEqual(CredentialPath.fromProfile("e,t", source: CredentialPath.sourceSDK, securityToken: "token"), "e,t")
        XCTAssertEqual(CredentialPath.fromProfile("p,t,r,t", source: CredentialPath.sourceCLI, securityToken: "token"), "c,t,r,t")
        XCTAssertEqual(CredentialPath.fromProfile("m,t", source: CredentialPath.sourceCLI, securityToken: "token"), "m,t")
        XCTAssertEqual(CredentialPath.fromProfile("i,f,t", source: CredentialPath.sourceCLI, securityToken: "token"), "i,f,t")
        XCTAssertEqual(CredentialPath.rewriteSource("x,t", source: CredentialPath.sourceSDK), "s,t")
        XCTAssertEqual(CredentialPath.rewriteSource("not-a-source,t", source: CredentialPath.sourceSDK),
                       "s,not-a-source,t")
        XCTAssertEqual(CredentialPath.rewriteSource("", source: CredentialPath.sourceSDK), "")
    }

    func testMaterialSourceKindsAndTypes() {
        XCTAssertEqual(CredentialPath.materialSource(explicit: 2, env: 0), "p")
        XCTAssertEqual(CredentialPath.materialSource(explicit: 0, env: 2), "e")
        XCTAssertEqual(CredentialPath.materialSource(explicit: 1, env: 1), "m")
        XCTAssertEqual(CredentialPath.materialType(securityToken: ""), "a")
        XCTAssertEqual(CredentialPath.materialType(securityToken: "token"), "t")
        XCTAssertTrue(CredentialPath.sourceMatched("j"))
        XCTAssertFalse(CredentialPath.sourceMatched("q"))
    }
}

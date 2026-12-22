#if SDK_OIDC_INTEGRATION
import Foundation
import XCTest
import AlibabaCloudCredentials

final class GitHubOIDCTests: XCTestCase {
    func testOIDCAndAssumeRole() async throws {
        let env = ProcessInfo.processInfo.environment
        let session = try XCTUnwrap(env["ALIBABA_CLOUD_ROLE_SESSION_NAME"])
        let source = try XCTUnwrap(env["ALIBABA_CLOUD_ROLE_ARN"])
        let target = try XCTUnwrap(env["SDK_CI_TARGET_ROLE_ARN"])
        XCTAssertNotEqual(source, target)
        let oidc = try OIDCRoleArnCredentialProvider(config: Config([
            "roleArn": source, "roleSessionName": session,
            "oidcProviderArn": try XCTUnwrap(env["ALIBABA_CLOUD_OIDC_PROVIDER_ARN"]),
            "oidcTokenFilePath": try XCTUnwrap(env["ALIBABA_CLOUD_OIDC_TOKEN_FILE"]),
            "connectTimeout": 10000, "timeout": 15000
        ]))
        let role = try RamRoleArnCredentialProvider(config: Config([
            "roleArn": target, "roleSessionName": session + "-chain",
            "externalId": "for-test", "roleSessionExpiration": 900,
            "connectTimeout": 10000, "timeout": 15000
        ]), sourceProvider: oidc)
        let first = try await exchange(oidc, action: "AssumeRoleWithOIDC")
        let second = try await exchange(role, action: "AssumeRole")
        XCTAssertFalse(first.getSecurityToken() == second.getSecurityToken())
    }

    private func exchange(_ provider: CredentialsProvider, action: String) async throws -> Credential {
        let value: Credential?
        do {
            value = try await provider.getCredential()
        } catch {
            // Transport errors may contain signed URLs.
            throw NSError(domain: "STS", code: 1, userInfo: [NSLocalizedDescriptionKey: action + " failed"])
        }
        let session = try XCTUnwrap(value)
        XCTAssertFalse(session.getAccessKeyId().isEmpty)
        XCTAssertFalse(session.getAccessKeySecret().isEmpty)
        XCTAssertFalse(session.getSecurityToken().isEmpty)
        return session
    }
}
#endif

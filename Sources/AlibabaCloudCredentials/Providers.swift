import Foundation
import Dispatch
import Tea

open class CredentialsProvider : NSObject {
    let DateFormat : String = "yyyy-MM-dd'T'HH:mm:ss'Z'"
    var credential: Credential?
    var expiration: TimeInterval?

    func shouldRefresh() -> Bool {
        // Align with Python/Java/Node session stale window: refresh 15 minutes before expiration.
        Double(expiration ?? 0) - Double(Date().timeIntervalSince1970) <= 15 * 60
    }

    public func getCredential() async throws -> Credential? {
        if shouldRefresh() {
            credential = try await refreshCredential();
        }
        return credential
    }
    
    func refreshCredential() async throws -> Credential? {
        return credential
    }
}

public class EcsRamRoleCredentialProvider: CredentialsProvider {
    private let urlInEcsMetaData: String = "/latest/meta-data/ram/security-credentials/"
    private let ecsMetaDataFetchErrorMsg: String = "Failed to get RAM session credentials from ECS metadata service."
    private let metadataServiceHost: String = "100.100.100.200"

    private var roleName: String
    private var connectionTimeout : Int
    private var readTimeout : Int

    public init(config: Config) throws {
        self.roleName = config.roleName ?? ""
        self.connectionTimeout = config.connectTimeout ?? 1000
        self.readTimeout = config.timeout ?? 1000
    }

    override func refreshCredential() async throws -> Credential {
        let request = Tea.TeaRequest()
        request.method = "GET"
        request.pathname = urlInEcsMetaData
        request.headers = [
            "host": metadataServiceHost,
            "user-agent": getDefaultUserAgent()
        ]
        let runtime : [String: Any] = [
            "connectTimeout": self.connectionTimeout,
            "readTimeout": self.readTimeout
        ]
        var response: Tea.TeaResponse
        if self.roleName.isEmpty {
            response = try await Tea.TeaCore.doAction(request, runtime)
            let content = String(data: response.body!, encoding: .utf8)
            if response.statusCode == 404 {
                throw CredentialException.InvalidData("The role name was not found in the instance")
            }
            if response.statusCode != 200 {
                throw CredentialException.InvalidData(ecsMetaDataFetchErrorMsg + " HttpCode=" + String(response.statusCode))
            }
            if content != nil && content != "" {
                self.roleName = content ?? ""
            }
        }
        request.pathname = urlInEcsMetaData + self.roleName
        response = try await Tea.TeaCore.doAction(request, runtime)
        if response.statusCode != 200 {
            throw CredentialException.InvalidData(ecsMetaDataFetchErrorMsg + " HttpCode=" + String(response.statusCode))
        }
        let content = String(data: response.body!, encoding: .utf8) ?? "{}"
        let result: [String: AnyObject] = content.jsonDecode()
        let code: String = result["Code"] as? String ?? ""
        if code == "Success" {
            let ak: String = result["AccessKeyId"] as! String
            let secret: String = result["AccessKeySecret"] as! String
            let expiration: String = result["Expiration"] as! String
            super.expiration = expiration.convertToDate(format: DateFormat).toTimestamp()
            let token: String = result["SecurityToken"] as! String
            let credential : StsCredential = try StsCredential(ak, secret, token)
            credential.credentialPath = CredentialPath.instanceRolePath
            return credential
        } else {
            throw CredentialException.RequestError(result)
        }
    }

}

open class RamRoleArnCredentialProvider: CredentialsProvider {
    private var roleSessionName: String
    private var regionId: String
    private var durationSeconds: Int
    private let accessKeyId: String
    private let accessKeySecret: String
    private let securityToken: String
    private let stsHost: String
    private let transportProtocol: String

    /// Ordered path of the material this provider assumes the role with, with
    /// the AssumeRole action appended, e.g. `e,a,r,t`.
    let credentialPath: String

    /// Upstream provider for composable chains such as OIDC -> AssumeRole ->
    /// AssumeRole. Each refresh acquires one upstream snapshot and signs the
    /// AssumeRole call with it; nil keeps the Config-only static material.
    private let sourceProvider: CredentialsProvider?

    private var roleArn: String
    private var policy: String
    private let externalId: String?
    private var connectionTimeout : Int
    private var readTimeout : Int

    public init(config: Config) throws {
        let material = try CredentialPath.resolveStaticMaterial(
            accessKeyId: config.accessKeyId,
            accessKeySecret: config.accessKeySecret,
            securityToken: config.securityToken
        )
        self.sourceProvider = nil
        self.accessKeyId = material.accessKeyId
        self.accessKeySecret = material.accessKeySecret
        self.securityToken = material.securityToken
        self.credentialPath = CredentialPath.appendAction(
            material.credentialPath,
            action: CredentialPath.actionAssumeRole,
            typeCode: CredentialPath.typeSTS
        )
        self.stsHost = (config.host?.isEmpty == false) ? config.host! : "sts.aliyuncs.com"
        self.transportProtocol = (config.protocol_?.isEmpty == false) ? config.protocol_! : "https"
        self.roleArn = config.roleArn ?? ""
        self.regionId = config.regionId ?? "cn-hangzhou"
        self.policy = config.policy ?? ""
        self.externalId = config.externalId
        self.roleSessionName =  config.roleSessionName ?? "defaultSessionName"
        self.durationSeconds = config.roleSessionExpiration ?? 3600
        self.connectionTimeout = config.connectTimeout ?? 1000
        self.readTimeout = config.timeout ?? 1000
    }

    /// Composable chain entry. The existing Config-only initializer keeps its
    /// behavior; this one signs every AssumeRole with the single snapshot
    /// acquired from `sourceProvider` and reports the upstream path with
    /// `r,t` appended, together with the cached signing material.
    public init(config: Config, sourceProvider: CredentialsProvider) throws {
        self.sourceProvider = sourceProvider
        self.accessKeyId = ""
        self.accessKeySecret = ""
        self.securityToken = ""
        self.credentialPath = ""
        self.stsHost = (config.host?.isEmpty == false) ? config.host! : "sts.aliyuncs.com"
        self.transportProtocol = (config.protocol_?.isEmpty == false) ? config.protocol_! : "https"
        self.roleArn = config.roleArn ?? ""
        self.regionId = config.regionId ?? "cn-hangzhou"
        self.policy = config.policy ?? ""
        self.externalId = config.externalId
        self.roleSessionName =  config.roleSessionName ?? "defaultSessionName"
        self.durationSeconds = config.roleSessionExpiration ?? 3600
        self.connectionTimeout = config.connectTimeout ?? 1000
        self.readTimeout = config.timeout ?? 1000
    }

    override func refreshCredential() async throws -> Credential {
        let signingAccessKeyId: String
        let signingAccessKeySecret: String
        let signingSecurityToken: String
        let signingCredentialPath: String
        if let sourceProvider = self.sourceProvider {
            guard let upstream = try await sourceProvider.getCredential() else {
                throw CredentialException.EmptyOrNil("upstream credential of ram_role_arn cannot be empty.")
            }
            signingAccessKeyId = upstream.getAccessKeyId()
            signingAccessKeySecret = upstream.getAccessKeySecret()
            signingSecurityToken = upstream.getSecurityToken()
            signingCredentialPath = CredentialPath.appendAction(
                upstream.getCredentialPath() ?? "",
                action: CredentialPath.actionAssumeRole,
                typeCode: CredentialPath.typeSTS
            )
        } else {
            signingAccessKeyId = self.accessKeyId
            signingAccessKeySecret = self.accessKeySecret
            signingSecurityToken = self.securityToken
            signingCredentialPath = self.credentialPath
        }
        let request = Tea.TeaRequest()
        request.protocol_ = self.transportProtocol
        request.method = "GET"
        request.pathname = "/"
        request.headers = [
            "host": self.stsHost,
            "user-agent": getDefaultUserAgent()
        ]
        let runtime : [String: Any] = [
            "connectTimeout": self.connectionTimeout,
            "readTimeout": self.readTimeout
        ]
        var response: Tea.TeaResponse
        var params: [String: String] = [String: String]()
        params["Action"] = "AssumeRole"
        params["Format"] = "JSON"
        params["Version"] = "2015-04-01"
        params["DurationSeconds"] = self.durationSeconds.toString();
        params["RoleArn"] = self.roleArn;
        params["AccessKeyId"] = signingAccessKeyId;
        params["RegionId"] = self.regionId;
        params["RoleSessionName"] = self.roleSessionName;
        params["SignatureVersion"] = "1.0"
        params["SignatureMethod"] = "HMAC-SHA1"
        params["Timestamp"] = Date().toString(format: DateFormat)
        params["SignatureNonce"] = uuid()
        if !signingSecurityToken.isEmpty {
            params["SecurityToken"] = signingSecurityToken
        }
        if let externalId = self.externalId, !externalId.isEmpty {
            params["ExternalId"] = externalId
        }
        if !self.policy.isEmpty {
            params["Policy"] = self.policy
        }
        var strToSign: String = stringToSign(method: "GET", query: params)
        params["Signature"] = strToSign.generateSignature(secret: signingAccessKeySecret + "&")
        request.query = params
        response = try await Tea.TeaCore.doAction(request, runtime);
        let content = String(data: response.body!, encoding: .utf8) ?? "{}"
        let result: [String: AnyObject] = content.jsonDecode()
        if result.keys.contains("Credentials") {
            let credentials: [String: String] = result["Credentials"] as! [String: String]
            let ak: String = credentials["AccessKeyId"] as! String
            let secret: String = credentials["AccessKeySecret"] as! String
            let token: String = credentials["SecurityToken"] as! String
            let expiration: String = credentials["Expiration"] as! String
            super.expiration = expiration.convertToDate(format: DateFormat).toTimestamp()
            let credential : StsCredential = try StsCredential(ak, secret, token)
            credential.credentialPath = signingCredentialPath
            return credential
        } else {
            throw CredentialException.RequestError(result)
        }
    }
}

open class RsaKeyPairCredentialProvider: CredentialsProvider {
    private var regionId: String
    private var durationSeconds: Int

    private let publicKeyId: String
    private let privateKeySecret: String
    private var connectionTimeout : Int
    private var readTimeout : Int

    /// Fixed path of an RSA-key-pair session credential: the private key signed
    /// the request and the final material is an RSA-signed key pair.
    let credentialPath: String

    public init(config: Config) throws {
        if (config.publicKeyId ?? "").isEmpty || (config.privateKeySecret ?? "").isEmpty {
            throw CredentialException.EmptyOrNil(
                    "You must provide a valid pair of Public Key ID(Config.publicKeyId) and Private Key Secret(Config.privateKeySecret)."
            )
        }
        self.credentialPath = CredentialPath.rsaKeyPairPath
        self.publicKeyId = config.publicKeyId!
        self.privateKeySecret = config.privateKeySecret!
        self.regionId = config.regionId ?? "cn-hangzhou"
        self.durationSeconds = config.roleSessionExpiration ?? 3600
        self.connectionTimeout = config.connectTimeout ?? 1000
        self.readTimeout = config.timeout ?? 1000
    }

    override func refreshCredential() async throws -> Credential {
        let request = Tea.TeaRequest()
        request.method = "GET"
        request.pathname = "/"
        request.headers = [
            "host": "sts.aliyuncs.com",
            "user-agent": getDefaultUserAgent()
        ]
        let runtime : [String: Any] = [
            "connectTimeout": self.connectionTimeout,
            "readTimeout": self.readTimeout
        ]
        var response: Tea.TeaResponse
        var params: [String: String] = [String: String]()
        params["Action"] = "GenerateSessionAccessKey"
        params["Format"] = "JSON"
        params["Version"] = "2015-04-01"
        params["DurationSeconds"] = self.durationSeconds.toString();
        params["AccessKeyId"] = self.publicKeyId;
        params["RegionId"] = self.regionId;
        params["SignatureVersion"] = "1.0"
        params["SignatureMethod"] = "HMAC-SHA1"
        params["Timestamp"] = Date().toString(format: DateFormat)
        params["SignatureNonce"] = uuid()
        var strToSign: String = stringToSign(method: "GET", query: params)
        params["Signature"] = strToSign.generateSignature(secret: self.privateKeySecret + "&")
        request.query = params
        response = try await Tea.TeaCore.doAction(request, runtime);
        let content = String(data: response.body!, encoding: .utf8) ?? "{}"
        let result: [String: AnyObject] = content.jsonDecode()
        if result.keys.contains("SessionAccessKey") {
            let credentials: [String: String] = result["SessionAccessKey"] as! [String: String]
            let ak: String = credentials["SessionAccessKeyId"] as! String
            let secret: String = credentials["SessionAccessKeySecret"] as! String
            let expiration: String = credentials["Expiration"] as! String
            super.expiration = expiration.convertToDate(format: DateFormat).toTimestamp()
            let credential : AccessKeyCredential = try AccessKeyCredential(ak, secret)
            credential.credentialPath = self.credentialPath
            return credential
        } else {
            throw CredentialException.RequestError(result)
        }
    }
}

open class URICredentialProvider: CredentialsProvider {
    private let credentialsURI: String
    private var connectionTimeout : Int
    private var readTimeout : Int

    public init(config: Config) throws {
        if (config.credentialsURI ?? "").isEmpty {
            throw CredentialException.EmptyOrNil("Credential URI cannot be empty.")
        }
        self.credentialsURI = config.credentialsURI!
        self.connectionTimeout = config.connectTimeout ?? 1000
        self.readTimeout = config.timeout ?? 1000
    }

    override func refreshCredential() async throws -> Credential {
        let request = Tea.TeaRequest()
        request.method = "GET"
        request.headers = [
            "host": credentialsURI
        ]
        let runtime : [String: Any] = [
            "connectTimeout": self.connectionTimeout,
            "readTimeout": self.readTimeout
        ]
        var response: Tea.TeaResponse
        response = try await Tea.TeaCore.doAction(request, runtime);
        if response.statusCode >= 300 || response.statusCode < 200 {
            throw CredentialException.InvalidData("Failed to get credentials from server: \(self.credentialsURI)" + "\nHttpStatusCode=\(String(response.statusCode))" + "\nHttpRAWContent=\(String(data: response.body!, encoding: .utf8) ?? "")")
        }
        let content = String(data: response.body!, encoding: .utf8) ?? "{}"
        let result: [String: AnyObject] = content.jsonDecode()
        let code: String = result["Code"] as? String ?? ""
        if code == "Success" {
            let ak: String = result["AccessKeyId"] as! String
            let secret: String = result["AccessKeySecret"] as! String
            let token: String = result["SecurityToken"] as! String
            let expiration: String = result["Expiration"] as! String
            super.expiration = expiration.convertToDate(format: DateFormat).toTimestamp()
            let credential : StsCredential = try StsCredential(ak, secret, token)
            credential.credentialPath = CredentialPath.uriPath
            return credential
        } else {
            throw CredentialException.RequestError(result)
        }
    }
}

/// OIDC Role ARN credentials via STS AssumeRoleWithOIDC.
open class OIDCRoleArnCredentialProvider: CredentialsProvider {
    private let roleArn: String
    private let oidcProviderArn: String
    private let oidcToken: String
    private let oidcTokenFilePath: String
    private let roleSessionName: String
    private let durationSeconds: Int
    private let policy: String
    private let stsHost: String
    private let transportProtocol: String
    private let connectionTimeout: Int
    private let readTimeout: Int

    /// Ordered path of the token source with the OIDC exchange appended, e.g.
    /// `e,w,t` when the token came from the environment, or `e,o,w,t` when the
    /// environment pointed at the token file.
    let credentialPath: String

    public init(config: Config) throws {
        let env = ProcessInfo.processInfo.environment
        let roleArn = (config.roleArn?.isEmpty == false ? config.roleArn : nil)
            ?? env["ALIBABA_CLOUD_ROLE_ARN"]
            ?? ""
        let oidcProviderArn = (config.oidcProviderArn?.isEmpty == false ? config.oidcProviderArn : nil)
            ?? env["ALIBABA_CLOUD_OIDC_PROVIDER_ARN"]
            ?? ""
        let configuredToken = (config.oidcToken?.isEmpty == false ? config.oidcToken : nil)
        let environmentToken = (env["ALIBABA_CLOUD_OIDC_TOKEN"]?.isEmpty == false ? env["ALIBABA_CLOUD_OIDC_TOKEN"] : nil)
        let configuredTokenFile = (config.oidcTokenFilePath?.isEmpty == false ? config.oidcTokenFilePath : nil)
        let environmentTokenFile = (env["ALIBABA_CLOUD_OIDC_TOKEN_FILE"]?.isEmpty == false ? env["ALIBABA_CLOUD_OIDC_TOKEN_FILE"] : nil)
        let roleSessionName = (config.roleSessionName?.isEmpty == false ? config.roleSessionName : nil)
            ?? env["ALIBABA_CLOUD_ROLE_SESSION_NAME"]
            ?? "credentials-swift-\(Int(Date().timeIntervalSince1970))"
        let durationSeconds = config.roleSessionExpiration ?? 3600

        if roleArn.isEmpty {
            throw CredentialException.EmptyOrNil(
                "roleArn or environment variable ALIBABA_CLOUD_ROLE_ARN cannot be empty."
            )
        }
        if oidcProviderArn.isEmpty {
            throw CredentialException.EmptyOrNil(
                "oidcProviderArn or environment variable ALIBABA_CLOUD_OIDC_PROVIDER_ARN cannot be empty."
            )
        }

        // The source is decided at construction time, before the exchange.
        let tokenSource: String
        if configuredToken != nil {
            tokenSource = CredentialPath.sourceParams
        }
        else if environmentToken != nil {
            tokenSource = CredentialPath.sourceEnv
        }
        else if configuredTokenFile != nil {
            tokenSource = CredentialPath.sourceParams + "," + CredentialPath.sourceOIDCFile
        }
        else if environmentTokenFile != nil {
            tokenSource = CredentialPath.sourceEnv + "," + CredentialPath.sourceOIDCFile
        }
        else {
            throw CredentialException.EmptyOrNil(
                "oidcTokenFilePath or environment variable ALIBABA_CLOUD_OIDC_TOKEN_FILE cannot be empty."
            )
        }
        if durationSeconds < 900 {
            throw CredentialException.InvalidData(
                "session duration should be in the range of 900s - max session duration"
            )
        }

        self.roleArn = roleArn
        self.oidcProviderArn = oidcProviderArn
        self.oidcToken = configuredToken ?? environmentToken ?? ""
        self.oidcTokenFilePath = configuredTokenFile ?? environmentTokenFile ?? ""
        self.roleSessionName = roleSessionName
        self.durationSeconds = durationSeconds
        self.policy = config.policy ?? ""
        self.connectionTimeout = config.connectTimeout ?? 5000
        self.readTimeout = config.timeout ?? 10000
        self.stsHost = OIDCRoleArnCredentialProvider.resolveStsHost(config: config, env: env)
        self.transportProtocol = (config.protocol_?.isEmpty == false) ? config.protocol_! : "https"
        self.credentialPath = tokenSource + "," + CredentialPath.actionOIDC + "," + CredentialPath.typeSTS
    }

    static func resolveStsHost(config: Config, env: [String: String] = ProcessInfo.processInfo.environment) -> String {
        if let host = config.host, !host.isEmpty {
            return host
        }
        let region = (config.regionId?.isEmpty == false ? config.regionId : nil)
            ?? (env["ALIBABA_CLOUD_STS_REGION"]?.isEmpty == false ? env["ALIBABA_CLOUD_STS_REGION"] : nil)
        if let region = region, !region.isEmpty {
            return "sts.\(region).aliyuncs.com"
        }
        return "sts.aliyuncs.com"
    }

    func readOIDCToken() async throws -> String {
        if !oidcToken.isEmpty {
            return oidcToken
        }
        let path = oidcTokenFilePath
        return try await withCheckedThrowingContinuation { continuation in
            // File I/O must not block Swift's cooperative executor.
            DispatchQueue.global(qos: .utility).async {
                do {
                    continuation.resume(returning: try String(contentsOfFile: path, encoding: .utf8))
                } catch {
                    continuation.resume(throwing: CredentialException.InvalidData(
                        "Failed to read OIDC token file: \(path)"
                    ))
                }
            }
        }
    }

    func buildAssumeRoleWithOIDCRequest(token: String) -> Tea.TeaRequest {
        let request = Tea.TeaRequest()
        request.protocol_ = transportProtocol
        request.method = "POST"
        request.pathname = "/"
        request.headers = [
            "host": stsHost,
            "user-agent": getDefaultUserAgent(),
            "content-type": "application/x-www-form-urlencoded"
        ]
        request.query = [
            "Action": "AssumeRoleWithOIDC",
            "Format": "JSON",
            "Version": "2015-04-01",
            "Timestamp": Date().toString(format: DateFormat)
        ]
        var bodyForm: [String: Any] = [
            "RoleArn": roleArn,
            "OIDCProviderArn": oidcProviderArn,
            "OIDCToken": token,
            "RoleSessionName": roleSessionName,
            "DurationSeconds": durationSeconds.toString()
        ]
        if !policy.isEmpty {
            bodyForm["Policy"] = policy
        }
        let formBody = httpQueryString(query: bodyForm)
        request.body = InputStream(data: Data(formBody.utf8))
        return request
    }

    func parseOIDCCredentials(from result: [String: AnyObject]) throws -> StsCredential {
        guard let credentials = result["Credentials"] as? [String: Any] else {
            throw CredentialException.RequestError(result)
        }
        guard let ak = credentials["AccessKeyId"] as? String,
              let secret = credentials["AccessKeySecret"] as? String,
              let token = credentials["SecurityToken"] as? String,
              let expiration = credentials["Expiration"] as? String,
              !ak.isEmpty, !secret.isEmpty, !token.isEmpty else {
            throw CredentialException.RequestError(result)
        }
        self.expiration = expiration.convertToDate(format: DateFormat).toTimestamp()
        let credential = try StsCredential(ak, secret, token)
        credential.credentialPath = self.credentialPath
        return credential
    }

    func processOIDCResponse(statusCode: Int32, body: Data?) throws -> Credential {
        let content = String(data: body ?? Data(), encoding: .utf8) ?? "{}"
        if statusCode != 200 {
            throw CredentialException.InvalidData(
                "error refreshing credentials from oidc_role_arn, http_code: \(statusCode), result: \(content)"
            )
        }
        let result: [String: AnyObject] = content.jsonDecode()
        return try parseOIDCCredentials(from: result)
    }

    override func refreshCredential() async throws -> Credential {
        let token = try await readOIDCToken()
        let request = buildAssumeRoleWithOIDCRequest(token: token)
        let runtime: [String: Any] = [
            "connectTimeout": connectionTimeout,
            "readTimeout": readTimeout
        ]
        let response = try await Tea.TeaCore.doAction(request, runtime)
        return try processOIDCResponse(statusCode: response.statusCode, body: response.body)
    }
}

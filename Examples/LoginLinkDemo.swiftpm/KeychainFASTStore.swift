// Login Links example app. Copyright (C) 2026 Simcast Inc. AGPL-3.0.

import Foundation
import Security
import SwiftXMPP

/// FAST tokens in the Keychain, one item per account.
///
/// `…ThisDeviceOnly` keeps them out of backups and off other devices, as
/// XEP-0484 requires: a token restored onto another phone would be a second
/// device the server thinks is this one.
final class KeychainFASTStore: FASTTokenStore {
    private let service = "LoginLinkDemo.fast"

    private func query(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    func loadFASTToken(for account: String) -> FASTToken? {
        var query = query(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(FASTToken.self, from: data)
    }

    func saveFASTToken(_ token: FASTToken, for account: String) {
        guard let data = try? JSONEncoder().encode(token) else { return }
        SecItemDelete(query(account) as CFDictionary)
        var item = query(account)
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(item as CFDictionary, nil)
    }

    func deleteFASTToken(for account: String) {
        SecItemDelete(query(account) as CFDictionary)
    }
}

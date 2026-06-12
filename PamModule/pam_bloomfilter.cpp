/*
 * pam_bloomfilter.cpp
 * Исправленная версия:
 * - При смене пароля повторяет запрос до успеха
 * - Корректно обрабатывает ошибки
 */

#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <shadow.h>
#include <unistd.h>
#include <syslog.h>
#include <ctime>
#include <fstream>
#include <vector>
#include <string>
#include <cmath>
#include <array>
#include <cstring>
#include <cstdint>

// ---------- xxHash64 (полная реализация) ----------
class xxHash64 {
private:
    static constexpr uint64_t PRIME64_1 = 0x9E3779B185EBCA87ULL;
    static constexpr uint64_t PRIME64_2 = 0xC2B2AE3D27D4EB4FULL;
    static constexpr uint64_t PRIME64_3 = 0x165667B19E3779F9ULL;
    static constexpr uint64_t PRIME64_4 = 0x85EBCA77C2B2AE63ULL;
    static constexpr uint64_t PRIME64_5 = 0x27D4EB2F165667C5ULL;

public:
    explicit xxHash64(uint64_t seed = 0) noexcept
        : m_seed(seed), m_state{seed + PRIME64_5, seed, seed, seed - PRIME64_1},
          m_memSize(0), m_totalLen(0) {}

    void update(const void* input, size_t length) noexcept {
        if (!input || length == 0) return;
        m_totalLen += length;
        const uint8_t* data = static_cast<const uint8_t*>(input);
        if (m_memSize > 0) {
            size_t fill = std::min(length, 32 - m_memSize);
            std::copy(data, data + fill, m_memory.begin() + m_memSize);
            m_memSize += fill;
            data += fill;
            length -= fill;
            if (m_memSize == 32) {
                processBuffer(m_memory.data(), 32);
                m_memSize = 0;
            }
        }
        if (length >= 32) {
            size_t blocks = length / 32;
            processBuffer(data, blocks * 32);
            data += blocks * 32;
            length -= blocks * 32;
        }
        if (length > 0) {
            std::copy(data, data + length, m_memory.begin() + m_memSize);
            m_memSize += length;
        }
    }

    [[nodiscard]] uint64_t digest() const noexcept {
        uint64_t hash;
        if (m_totalLen >= 32) {
            hash = rotateLeft(m_state[0], 1) +
                   rotateLeft(m_state[1], 7) +
                   rotateLeft(m_state[2], 12) +
                   rotateLeft(m_state[3], 18);
        } else {
            hash = m_state[2] + PRIME64_5;
        }
        hash += static_cast<uint64_t>(m_totalLen);
        const uint8_t* data = m_memory.data();
        size_t remaining = m_memSize;
        size_t offset = 0;
        while (remaining >= 8) {
            uint64_t lane = read64LE(data + offset);
            hash ^= round(0, lane);
            hash = rotateLeft(hash, 27) * PRIME64_1 + PRIME64_4;
            offset += 8;
            remaining -= 8;
        }
        while (remaining >= 4) {
            uint32_t lane = read32LE(data + offset);
            hash ^= static_cast<uint64_t>(lane) * PRIME64_1;
            hash = rotateLeft(hash, 23) * PRIME64_2 + PRIME64_3;
            offset += 4;
            remaining -= 4;
        }
        while (remaining > 0) {
            hash ^= static_cast<uint64_t>(data[offset]) * PRIME64_5;
            hash = rotateLeft(hash, 11) * PRIME64_1;
            ++offset;
            --remaining;
        }
        hash = finalMix(hash);
        return hash;
    }

    [[nodiscard]] static uint64_t hashToUint64(const std::string& str, size_t salt = 0, uint64_t seed = 0) noexcept {
        std::string salted = std::to_string(salt) + str + std::to_string(salt);
        xxHash64 hasher(seed);
        hasher.update(salted.data(), salted.size());
        return hasher.digest();
    }

private:
    [[nodiscard]] static uint64_t read64LE(const uint8_t* data) noexcept {
        return static_cast<uint64_t>(data[0]) |
               (static_cast<uint64_t>(data[1]) << 8) |
               (static_cast<uint64_t>(data[2]) << 16) |
               (static_cast<uint64_t>(data[3]) << 24) |
               (static_cast<uint64_t>(data[4]) << 32) |
               (static_cast<uint64_t>(data[5]) << 40) |
               (static_cast<uint64_t>(data[6]) << 48) |
               (static_cast<uint64_t>(data[7]) << 56);
    }
    [[nodiscard]] static uint32_t read32LE(const uint8_t* data) noexcept {
        return static_cast<uint32_t>(data[0]) |
               (static_cast<uint32_t>(data[1]) << 8) |
               (static_cast<uint32_t>(data[2]) << 16) |
               (static_cast<uint32_t>(data[3]) << 24);
    }
    [[nodiscard]] static uint64_t rotateLeft(uint64_t x, unsigned r) noexcept {
        return (x << r) | (x >> (64 - r));
    }
    [[nodiscard]] static uint64_t round(uint64_t acc, uint64_t lane) noexcept {
        acc += lane * PRIME64_2;
        acc = rotateLeft(acc, 31);
        acc *= PRIME64_1;
        return acc;
    }
    [[nodiscard]] static uint64_t finalMix(uint64_t hash) noexcept {
        hash ^= hash >> 33;
        hash *= PRIME64_2;
        hash ^= hash >> 29;
        hash *= PRIME64_3;
        hash ^= hash >> 32;
        return hash;
    }
    void processBuffer(const uint8_t* buffer, size_t size) noexcept {
        const uint8_t* data = buffer;
        size_t blocks = size / 32;
        for (size_t i = 0; i < blocks; ++i) {
            uint64_t v1 = m_state[0];
            uint64_t v2 = m_state[1];
            uint64_t v3 = m_state[2];
            uint64_t v4 = m_state[3];
            v1 = round(v1, read64LE(data));
            v2 = round(v2, read64LE(data + 8));
            v3 = round(v3, read64LE(data + 16));
            v4 = round(v4, read64LE(data + 24));
            m_state[0] = v1;
            m_state[1] = v2;
            m_state[2] = v3;
            m_state[3] = v4;
            data += 32;
        }
    }
    uint64_t m_seed;
    std::array<uint64_t,4> m_state;
    std::array<uint8_t,32> m_memory;
    size_t m_memSize, m_totalLen;
};

// ---------- BloomFilter ----------
class BloomFilter {
private:
    size_t size_bits = 0;
    size_t expected_elements = 100000;
    double false_positive_rate = 0.01;
    std::vector<bool> bit_array;
    size_t hash_count = 0;
public:
    void setParameters(size_t expected, double fp_rate) {
        expected_elements = expected;
        false_positive_rate = fp_rate;
        double size_tmp = -(static_cast<double>(expected_elements) * log(fp_rate)) / (log(2)*log(2));
        size_bits = static_cast<size_t>(ceil(size_tmp));
        bit_array.assign(size_bits, false);
        double k = (static_cast<double>(size_bits) / expected_elements) * log(2);
        hash_count = static_cast<size_t>(ceil(k));
        if (hash_count < 1) hash_count = 1;
    }
    void add(const std::string& element) {
        for (size_t i = 0; i < hash_count; ++i) {
            uint64_t h = xxHash64::hashToUint64(element, i, 0);
            bit_array[h % size_bits] = true;
        }
    }
    bool contains(const std::string& element) const {
        for (size_t i = 0; i < hash_count; ++i) {
            uint64_t h = xxHash64::hashToUint64(element, i, 0);
            if (!bit_array[h % size_bits]) return false;
        }
        return true;
    }
    bool saveToFile(const std::string& filename) const {
        std::ofstream ofs(filename, std::ios::binary);
        if (!ofs) return false;
        ofs.write(reinterpret_cast<const char*>(&size_bits), sizeof(size_bits));
        ofs.write(reinterpret_cast<const char*>(&hash_count), sizeof(hash_count));
        size_t bytes = (size_bits + 7) / 8;
        std::vector<unsigned char> byte_array(bytes, 0);
        for (size_t i = 0; i < size_bits; ++i)
            if (bit_array[i]) byte_array[i/8] |= (1 << (i%8));
        ofs.write(reinterpret_cast<const char*>(byte_array.data()), bytes);
        return true;
    }
    bool loadFromFile(const std::string& filename) {
        std::ifstream ifs(filename, std::ios::binary);
        if (!ifs) return false;
        ifs.read(reinterpret_cast<char*>(&size_bits), sizeof(size_bits));
        ifs.read(reinterpret_cast<char*>(&hash_count), sizeof(hash_count));
        bit_array.assign(size_bits, false);
        size_t bytes = (size_bits + 7) / 8;
        std::vector<unsigned char> byte_array(bytes);
        ifs.read(reinterpret_cast<char*>(byte_array.data()), bytes);
        for (size_t i = 0; i < size_bits; ++i)
            if (byte_array[i/8] & (1 << (i%8))) bit_array[i] = true;
        return true;
    }
};

// ---------- Глобальные переменные ----------
static BloomFilter g_filter;
static std::string g_filter_path = "/etc/security/blacklist.bloom";
static bool g_filter_loaded = false;
static int g_min_password_len = 8;
static int g_max_password_age = 180;

static bool ensureFilterLoaded() {
    if (g_filter_loaded) return true;
    if (g_filter.loadFromFile(g_filter_path)) {
        g_filter_loaded = true;
        return true;
    }
    g_filter.setParameters(100000, 0.01);
    g_filter_loaded = true;
    return true;
}

static void saveFilter() {
    g_filter.saveToFile(g_filter_path);
}

static int getPasswordAge(const char* user) {
    struct spwd* shadow = getspnam(user);
    if (!shadow || shadow->sp_lstchg <= 0) return 0;
    time_t now = time(nullptr);
    return (now / 86400) - shadow->sp_lstchg;
}

static bool passwordMeetsBasicPolicy(const char* user, const char* password) {
    if (strlen(password) < static_cast<size_t>(g_min_password_len)) return false;
    if (getPasswordAge(user) >= g_max_password_age) return false;
    return true;
}

static bool isNewPasswordAcceptable(const char* user, const char* newpass) {
    if (strlen(newpass) < static_cast<size_t>(g_min_password_len)) return false;
    if (!ensureFilterLoaded()) return false;
    if (g_filter.contains(std::string(newpass))) return false;
    return true;
}

// ---------- PAM-функции ----------
extern "C" {

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    for (int i = 0; i < argc; ++i) {
        if (strncmp(argv[i], "minlen=", 7) == 0)
            g_min_password_len = atoi(argv[i] + 7);
        else if (strncmp(argv[i], "maxage=", 7) == 0)
            g_max_password_age = atoi(argv[i] + 7);
    }

    const char* user = nullptr;
    if (pam_get_user(pamh, &user, nullptr) != PAM_SUCCESS || !user)
        return PAM_USER_UNKNOWN;
    
    if (strcmp(user, "root") == 0) return PAM_SUCCESS;

    const char* password = nullptr;
    if (pam_get_authtok(pamh, PAM_AUTHTOK, &password, nullptr) != PAM_SUCCESS)
        return PAM_AUTH_ERR;

    if (!passwordMeetsBasicPolicy(user, password)) {
        pam_syslog(pamh, LOG_NOTICE, "User %s must change password", user);
        pam_error(pamh, "Password policy violation (length or age). Please change your password.");
        return PAM_NEW_AUTHTOK_REQD;
    }

    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    for (int i = 0; i < argc; ++i) {
        if (strncmp(argv[i], "minlen=", 7) == 0)
            g_min_password_len = atoi(argv[i] + 7);
        else if (strncmp(argv[i], "maxage=", 7) == 0)
            g_max_password_age = atoi(argv[i] + 7);
    }

    const char* user = nullptr;
    if (pam_get_user(pamh, &user, nullptr) != PAM_SUCCESS || !user)
        return PAM_USER_UNKNOWN;
    
    if (strcmp(user, "root") == 0) return PAM_IGNORE;

    // Первая фаза
    if (flags & PAM_PRELIM_CHECK) {
        return PAM_SUCCESS;
    }

    // Вторая фаза
    if (flags & PAM_UPDATE_AUTHTOK) {
        const char* new_password = nullptr;
        int ret = pam_get_authtok(pamh, PAM_AUTHTOK, &new_password, nullptr);
        if (ret != PAM_SUCCESS) {
            pam_syslog(pamh, LOG_ERR, "Cannot get new password for %s", user);
            return PAM_AUTHTOK_ERR;
        }

        if (!isNewPasswordAcceptable(user, new_password)) {
            pam_error(pamh, "Password rejected: too short or blacklisted. Please try again.");
            pam_syslog(pamh, LOG_NOTICE, "User %s failed password change", user);
            // Возвращаем TRY_AGAIN, чтобы passwd запросил пароль снова
            return PAM_TRY_AGAIN;
        }

        // Успех - добавляем в чёрный список
        ensureFilterLoaded();
        g_filter.add(std::string(new_password));
        saveFilter();
        pam_syslog(pamh, LOG_INFO, "Password for %s changed successfully", user);
        return PAM_SUCCESS;
    }

    return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    return PAM_IGNORE;
}

} // extern "C"

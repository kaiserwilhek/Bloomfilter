#include <iostream>
#include <vector>
#include <fstream>
#include <string>
#include <cstdlib>
#include <cmath>
#include <cstring>
#include <bitset>
#include <functional>
#include <cstdint>
#include <cstdint>
#include <cstddef>
#include <array>
#include <type_traits>
#include <time.h>


// Исправленная реализация MD5 с возвратом uint64_t

class xxHash64 {
private:
    // Константы для xxHash64
    static constexpr uint64_t PRIME64_1 = 0x9E3779B185EBCA87ULL;
    static constexpr uint64_t PRIME64_2 = 0xC2B2AE3D27D4EB4FULL;
    static constexpr uint64_t PRIME64_3 = 0x165667B19E3779F9ULL;
    static constexpr uint64_t PRIME64_4 = 0x85EBCA77C2B2AE63ULL;
    static constexpr uint64_t PRIME64_5 = 0x27D4EB2F165667C5ULL;

public:
    // Конструктор с seed (по умолчанию 0)
    explicit xxHash64(uint64_t seed = 0) noexcept
        : m_seed(seed)
        , m_state{seed + PRIME64_5, seed, seed, seed - PRIME64_1}
        , m_memSize(0)
        , m_totalLen(0) {}

    // Сброс состояния с новым seed
    void reset(uint64_t seed = 0) noexcept {
        m_seed = seed;
        m_state[0] = seed + PRIME64_5;
        m_state[1] = seed;
        m_state[2] = seed;
        m_state[3] = seed - PRIME64_1;
        m_memSize = 0;
        m_totalLen = 0;
    }

    // Обновление хеша новыми данными
    void update(const void* input, size_t length) noexcept {
        if (!input || length == 0) return;

        m_totalLen += length;
        const uint8_t* data = static_cast<const uint8_t*>(input);

        // Если есть остаток в буфере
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

        // Обрабатываем основные блоки по 32 байта
        if (length >= 32) {
            size_t blocks = length / 32;
            processBuffer(data, blocks * 32);
            data += blocks * 32;
            length -= blocks * 32;
        }

        // Сохраняем остаток в буфер
        if (length > 0) {
            std::copy(data, data + length, m_memory.begin() + m_memSize);
            m_memSize += length;
        }
    }

    // Получение финального хеша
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

        // Обработка остатка
        const uint8_t* data = m_memory.data();
        size_t remaining = m_memSize;
        size_t offset = 0;

        // Обрабатываем по 8 байт
        while (remaining >= 8) {
            uint64_t lane = read64LE(data + offset);
            hash ^= round(0, lane);
            hash = rotateLeft(hash, 27) * PRIME64_1 + PRIME64_4;
            offset += 8;
            remaining -= 8;
        }

        // Обрабатываем по 4 байта
        while (remaining >= 4) {
            uint32_t lane = read32LE(data + offset);
            hash ^= static_cast<uint64_t>(lane) * PRIME64_1;
            hash = rotateLeft(hash, 23) * PRIME64_2 + PRIME64_3;
            offset += 4;
            remaining -= 4;
        }

        // Обрабатываем оставшиеся байты
        while (remaining > 0) {
            hash ^= static_cast<uint64_t>(data[offset]) * PRIME64_5;
            hash = rotateLeft(hash, 11) * PRIME64_1;
            ++offset;
            --remaining;
        }

        // Финальное смешивание
        hash = finalMix(hash);
        return hash;
    }

    // Однопроходная функция для быстрого хеширования (из памяти)
    [[nodiscard]] static uint64_t hash(const void* input, size_t length, uint64_t seed = 0) noexcept {
        xxHash64 hasher(seed);
        hasher.update(input, length);
        return hasher.digest();
    }

    // Новая функция: хеширование строки с возвратом uint64_t
    [[nodiscard]] static uint64_t hashToUint64(const std::string& str, uint64_t seed = 0) noexcept {
        return hash(str.data(), str.size(), seed);
    }

    // Новая функция: хеширование строки с солью (как в MD5 примере)
    [[nodiscard]] static uint64_t hashToUint64(const std::string& str, int salt, uint64_t seed = 0) noexcept {
        std::string salted = std::to_string(salt) + str + std::to_string(salt);
        return hash(salted.data(), salted.size(), seed);
    }

    // Новая функция: хеширование строки с несколькими солями для Bloom Filter
    [[nodiscard]] static uint64_t hashToUint64(const std::string& str, size_t hash_num, uint64_t seed_base = 0) noexcept {
        // Используем hash_num как соль и также изменяем seed для разнообразия
        uint64_t seed = seed_base + (hash_num * PRIME64_5);
        std::string salted = std::to_string(hash_num) + str + std::to_string(hash_num);
        return hash(salted.data(), salted.size(), seed);
    }

    // Для обратной совместимости с кодом, использующим unsigned int
    [[nodiscard]] static unsigned int hashToUint32(const std::string& str, int salt = 0) noexcept {
        uint64_t result = hashToUint64(str, salt);
        return static_cast<unsigned int>(result ^ (result >> 32));
    }

    // Удобная функция для Bloom Filter (как в оригинальном примере)
    [[nodiscard]] uint64_t operator()(const std::string& str, size_t hash_num = 0) const noexcept {
        return hashToUint64(str, hash_num, m_seed);
    }

private:
    // Чтение 64-битного числа в little-endian формате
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

    // Чтение 32-битного числа в little-endian формате
    [[nodiscard]] static uint32_t read32LE(const uint8_t* data) noexcept {
        return static_cast<uint32_t>(data[0]) |
               (static_cast<uint32_t>(data[1]) << 8) |
               (static_cast<uint32_t>(data[2]) << 16) |
               (static_cast<uint32_t>(data[3]) << 24);
    }

    // Циклический сдвиг влево
    [[nodiscard]] static uint64_t rotateLeft(uint64_t x, unsigned r) noexcept {
        return (x << r) | (x >> (64 - r));
    }

    // Один раунд xxHash64
    [[nodiscard]] static uint64_t round(uint64_t acc, uint64_t lane) noexcept {
        acc += lane * PRIME64_2;
        acc = rotateLeft(acc, 31);
        acc *= PRIME64_1;
        return acc;
    }

    // Финальное смешивание
    [[nodiscard]] static uint64_t finalMix(uint64_t hash) noexcept {
        hash ^= hash >> 33;
        hash *= PRIME64_2;
        hash ^= hash >> 29;
        hash *= PRIME64_3;
        hash ^= hash >> 32;
        return hash;
    }

    // Обработка буфера данных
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

private:
    uint64_t m_seed;
    std::array<uint64_t, 4> m_state;  // v1, v2, v3, v4
    std::array<uint8_t, 32> m_memory; // Буфер для неполных блоков
    size_t m_memSize;                  // Размер данных в буфере
    size_t m_totalLen;                  // Общая длина обработанных данных
};

// Удобные алиасы для разных seed
using xxHash64Default = xxHash64;  // seed = 0

// Специализация std::hash для std::string с использованием xxHash64
namespace std {
    template<>
    struct hash<std::string> {
        size_t operator()(const std::string& str) const noexcept {
            return static_cast<size_t>(xxHash64::hashToUint64(str));
        }
    };
}
// Удобные алиасы для разных seed
using xxHash64Default = xxHash64;  // seed = 0

// Перегрузка оператора () для использования в хеш-таблицах
template<>
struct std::hash<xxHash64> {
    size_t operator()(const xxHash64& hasher) const noexcept {
        return static_cast<size_t>(hasher.digest());
    }
};

class BloomFilter {
private:
    size_t size_bits;
    size_t expected_elements;
    double false_positive_rate;
    std::vector<bool> bit_array;
    size_t hash_count;
    std::vector<std::string> vocabulary;

public:
    void load_vocabulary() {
        std::string filename;
        printf("ENTER FILENAME: ");
        std::getline(std::cin,filename);
        std::fstream file;
        file.open(filename, std::ios::in);
        if (!file.is_open()) {
            std::cerr << "ERROR OPENING FILE: " << filename << std::endl;
            exit(1);
        }

        std::cout << "\nLoading vocabulary from file...\n";
        vocabulary.clear();

        std::string line;
        while (std::getline(file, line)) {
            if (!line.empty()) {
                vocabulary.push_back(line);
            }
        }
        file.close();

        expected_elements = vocabulary.size();
        false_positive_rate = 0.01;
        std::cout << "Loaded " << expected_elements << " words\n";
    }

    void calculate_size() {
        if (expected_elements == 0) {
            std::cerr << "No vocabulary loaded!" << std::endl;
            exit(1);
        }

        double size_tmp = -(static_cast<double>(expected_elements) *
                           log(false_positive_rate)) / (log(2) * log(2));
        size_bits = static_cast<size_t>(ceil(size_tmp));
        bit_array.resize(size_bits, false);
        std::cout << "Bit array size: " << size_bits << " bits ("
                  << (size_bits + 7) / 8 << " bytes)\n";
    }

    void calculate_hash_count() {
        double k = (static_cast<double>(size_bits) /
                   static_cast<double>(expected_elements)) * log(2);
        hash_count = static_cast<size_t>(ceil(k));
        if (hash_count < 1) hash_count = 1;
        std::cout << "Hash functions count: " << hash_count << std::endl;
    }

    void add(const std::string& element) {
        for (size_t i = 0; i < hash_count; ++i) {
            // Используем новую 64-битную функцию
            uint64_t hash_value = xxHash64::hashToUint64(element, i, 0);
            size_t position = hash_value % size_bits;
            bit_array[position] = true;
        }
    }

    bool contains(const std::string& element) const {
        for (size_t i = 0; i < hash_count; ++i) {
            // Используем новую 64-битную функцию
            uint64_t hash_value = xxHash64::hashToUint64(element, i, 0);
            size_t position = hash_value % size_bits;
            if (!bit_array[position]) {
                return false; // Точное отсутствие
            }
        }
        return true; // Возможное присутствие (может быть ложным срабатыванием)
    }

    void fill_filter() {
        std::cout << "Filling Bloom filter..." << std::endl;
        for (const auto& word : vocabulary) {
            add(word);
        }
        std::cout << "Bloom filter filled with " << vocabulary.size()
                  << " elements\n";
    }

    void create_filter_from_vocabulary() {
        load_vocabulary();
        calculate_size();
        calculate_hash_count();
        fill_filter();
    }

    void save_to_file(const std::string& filename) const {
        std::ofstream file(filename, std::ios::binary);
        if (!file) {
            std::cerr << "Cannot open file for writing: " << filename << std::endl;
            return;
        }

        // Сохраняем метаданные
        file.write(reinterpret_cast<const char*>(&size_bits), sizeof(size_bits));
        file.write(reinterpret_cast<const char*>(&hash_count), sizeof(hash_count));
        file.write(reinterpret_cast<const char*>(&false_positive_rate),
                  sizeof(false_positive_rate));

        // Сохраняем битовый массив
        size_t bytes = (size_bits + 7) / 8;
        std::vector<unsigned char> byte_array(bytes, 0);

        for (size_t i = 0; i < size_bits; ++i) {
            if (bit_array[i]) {
                byte_array[i / 8] |= (1 << (i % 8));
            }
        }

        file.write(reinterpret_cast<const char*>(byte_array.data()), bytes);
        file.close();
        std::cout << "Bloom filter saved to " << filename << std::endl;
    }

    bool load_from_file(const std::string& filename) {
        std::ifstream file(filename, std::ios::binary);
        if (!file) {
            std::cerr << "Cannot open file: " << filename << std::endl;
            return false;
        }

        // Читаем метаданные
        file.read(reinterpret_cast<char*>(&size_bits), sizeof(size_bits));
        file.read(reinterpret_cast<char*>(&hash_count), sizeof(hash_count));
        file.read(reinterpret_cast<char*>(&false_positive_rate),
                 sizeof(false_positive_rate));

        // Читаем битовый массив
        bit_array.resize(size_bits, false);
        size_t bytes = (size_bits + 7) / 8;
        std::vector<unsigned char> byte_array(bytes);

        file.read(reinterpret_cast<char*>(byte_array.data()), bytes);

        // Восстанавливаем битовый массив
        for (size_t i = 0; i < size_bits; ++i) {
            if (byte_array[i / 8] & (1 << (i % 8))) {
                bit_array[i] = true;
            }
        }

        file.close();
        std::cout << "Bloom filter loaded from " << filename << std::endl;
        return true;
    }

    void print_statistics() {
        std::cout << "\n=== Bloom Filter Statistics ===\n";
        std::cout << "Bit array size: " << size_bits << " bits\n";
        std::cout << "Hash functions: " << hash_count << "\n";
        std::cout << "Expected elements: " << expected_elements << "\n";
        std::cout << "Target false positive rate: " << false_positive_rate << "\n";

        // Подсчет установленных битов
        size_t set_bits = 0;
        for (bool bit : bit_array) {
            if (bit) set_bits++;
        }

        double fill_ratio = static_cast<double>(set_bits) / size_bits;
        double estimated_fp_rate = pow(fill_ratio, hash_count);

        std::cout << "Set bits: " << set_bits << " ("
                  << fill_ratio * 100 << "%)\n";
        std::cout << "Estimated false positive rate: "
                  << estimated_fp_rate * 100 << "%\n";
    }

    void interactive_test() {
        std::cout << "\n=== Interactive Test ===\n";
        std::cout << "Enter words to check (or 'quit' to exit):\n";

        std::string word;
        while (true) {
            std::cout << "> ";
            std::getline(std::cin, word);

            if (word == "quit" || word == "exit") {
                break;
            }

            if (contains(word)) {
                std::cout << "Word \"" << word
                          << "\" is PROBABLY in the filter (may be false positive)\n";
            } else {
                std::cout << "Word \"" << word
                          << "\" is DEFINITELY NOT in the filter\n";
            }
        }
    }



    void filter_test() {
        std::cout << "\n=== Filter Test ==="<<std::endl;
        printf("You need to enter the path to the original vocabulary filename.\n");
        load_vocabulary();
        int mid = vocabulary.size()/2;
        std::string test_string = vocabulary[mid];
        //std::cout<<vocabulary[mid]<<std::endl;
        clock_t start_time_1, end_time_1, start_time_2, end_time_2;
        double elapsed_time_1, elapsed_time_2;

        // Начало отсчета времени
        start_time_1 = clock();
        // здесь тестируемый код или вызов функции
        for (int i = 0; i < 1000; i++) {
            for (int j=0; j<vocabulary.size();j++) {
                if (vocabulary[j]==test_string) {
                    break;
                }
            }
        }
        // Конец отсчета времени
        end_time_1 = clock();

        // Вычисление прошедшего времени
        elapsed_time_1 = (end_time_1 - start_time_1)/CLOCKS_PER_SEC;


        start_time_2 = clock();
        for (long long i = 0; i < 1000; i++) {
            bool test = contains(test_string);
        }
        // Конец отсчета времени
        end_time_2 = clock();
        // Вычисление прошедшего времени
        elapsed_time_2 = (end_time_2 - start_time_2)/CLOCKS_PER_SEC;

        printf("Elapsed time:\n\tbasic filter: %.6f sec\n\tbloom filter: %.6f sec.\n", elapsed_time_1, elapsed_time_2);
    }

    void start() {
        int choice;
        std::cout << "How to create filter:\n"
                  << "  1 - Create new from vocabulary\n"
                  << "  2 - Load from file\n"
                  << "  3 - Exit\n"
                  << "Choice: ";

        std::cin >> choice;
        std::cin.ignore(); // Очищаем буфер

        switch (choice) {
            case 1: {
                create_filter_from_vocabulary();
                print_statistics();

                std::cout << "\nSave to file? (y/n): ";
                char save_choice;
                std::cin >> save_choice;
                std::cin.ignore();

                if (save_choice == 'y' || save_choice == 'Y') {
                    std::string filename;
                    std::cout << "Enter filename: ";
                    std::getline(std::cin, filename);
                    save_to_file(filename);
                }
                int choice1;
                std::cout << "\nLoad test?\n\t1. - Yes, time test.\n\t2. - Yes, interactive test.\n\t3. - No, exit\nChoice: ";
                std::cin>>choice1;
                switch (choice1) {
                    case 1: {
                        filter_test();
                        break;
                    }
                    case 2: {
                        interactive_test();
                        break;
                    }
                    case 3: {
                        std::cout << "Exiting...\n";
                        return;
                    }
                    default:
                        std::cerr << "Invalid choice!\n";
                        return;
                }
                break;
            }
            case 2: {
                std::string filename;
                std::cout << "Enter filename: ";
                std::getline(std::cin, filename);

                if (load_from_file(filename)) {
                    int choice1;
                    std::cout << "\nLoad test?\n\t1. - Yes, time test.\n\t2. - Yes, interactive test.\n\t3. - No, exit\nChoice: ";
                    std::cin>>choice1;
                    std::cin.ignore();
                    switch (choice1) {
                        case 1: {
                            filter_test();
                            break;
                        }
                        case 2: {
                            interactive_test();
                            break;
                        }
                        case 3: {
                            std::cout << "Exiting...\n";
                            return;
                        }
                        default:
                            std::cerr << "Invalid choice!\n";
                            return;
                    }
                    break;
                }
                break;
            }
            case 3:
                std::cout << "Exiting...\n";
                return;
            default:
                std::cerr << "Invalid choice!\n";
                return;
        }
    }
};

int main() {
    std::cout << "=== Bloom Filter Implementation (64-bit xxHash) ===\n";
    BloomFilter bloom_filter;
    bloom_filter.start();

    std::cout << "\nPress Enter to exit...";
    std::cin.get();
    return 0;
}
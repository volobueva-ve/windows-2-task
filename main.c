#include <stdio.h>
#include <windows.h>

// Функция для преобразования RVA (Relative Virtual Address) в сырое смещение файла (File Offset)
// Это нужно, так как адреса в заголовках виртуальные, а файл мы читаем "как есть" с диска.
DWORD RvaToOffset(PIMAGE_NT_HEADERS pNtHdr, DWORD dwRva) {
    PIMAGE_SECTION_HEADER pSectionHdr = IMAGE_FIRST_SECTION(pNtHdr);
    WORD wSections = pNtHdr->FileHeader.NumberOfSections;

    for (WORD i = 0; i < wSections; i++) {
        // Проверяем, попадает ли RVA в диапазон этой секции
        if (dwRva >= pSectionHdr[i].VirtualAddress &&
            dwRva < (pSectionHdr[i].VirtualAddress + pSectionHdr[i].Misc.VirtualSize)) {
            
            // Формула: Offset = RVA - Section.VirtualAddress + Section.PointerToRawData
            return dwRva - pSectionHdr[i].VirtualAddress + pSectionHdr[i].PointerToRawData;
        }
    }
    return 0;
}

void PrintImports(LPVOID lpBase, PIMAGE_NT_HEADERS pNtHdr) {
    DWORD importDirRVA;
    
    // Получаем RVA таблицы импорта. Структура OptionalHeader немного отличается у 32 и 64 бит,
    // но DataDirectory находится в конце и доступ к нему можно унифицировать или разделить.
    // Для надежности проверим Magic.
    if (pNtHdr->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        PIMAGE_NT_HEADERS64 pNtHdr64 = (PIMAGE_NT_HEADERS64)pNtHdr;
        importDirRVA = pNtHdr64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    } else {
        PIMAGE_NT_HEADERS32 pNtHdr32 = (PIMAGE_NT_HEADERS32)pNtHdr;
        importDirRVA = pNtHdr32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    }

    if (importDirRVA == 0) {
        printf("No Import Table found.\n");
        return;
    }

    // Находим физическое смещение таблицы дескрипторов импорта
    DWORD importDirOffset = RvaToOffset(pNtHdr, importDirRVA);
    if (importDirOffset == 0) return;

    PIMAGE_IMPORT_DESCRIPTOR pImportDesc = (PIMAGE_IMPORT_DESCRIPTOR)((LPBYTE)lpBase + importDirOffset);

    printf("\n--- IMPORTS ---\n");

    // Итерируемся по DLL, пока Name не станет NULL
    while (pImportDesc->Name != 0) {
        DWORD nameOffset = RvaToOffset(pNtHdr, pImportDesc->Name);
        char* dllName = (char*)((LPBYTE)lpBase + nameOffset);
        printf("[%s]\n", dllName);

        // Thunk Table содержит список функций.
        // OriginalFirstThunk - это Import Lookup Table (ILT)
        // FirstThunk - это Import Address Table (IAT)
        // Обычно читают ILT, но если его нет (редко, но бывает), читают IAT.
        DWORD thunkRVA = pImportDesc->OriginalFirstThunk != 0 ? pImportDesc->OriginalFirstThunk : pImportDesc->FirstThunk;
        DWORD thunkOffset = RvaToOffset(pNtHdr, thunkRVA);
        
        // Тут нам снова нужно учесть битность, так как размер записи в Thunk Table разный (4 или 8 байт)
        if (pNtHdr->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            PIMAGE_THUNK_DATA64 pThunk = (PIMAGE_THUNK_DATA64)((LPBYTE)lpBase + thunkOffset);
            while (pThunk->u1.AddressOfData != 0) {
                // Если старший бит установлен, это импорт по ординалу
                if (pThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) {
                    printf("    - Ordinal: %llu\n", pThunk->u1.Ordinal & 0xFFFF);
                } else {
                    DWORD nameDataOffset = RvaToOffset(pNtHdr, (DWORD)pThunk->u1.AddressOfData);
                    PIMAGE_IMPORT_BY_NAME pImportByName = (PIMAGE_IMPORT_BY_NAME)((LPBYTE)lpBase + nameDataOffset);
                    printf("    - %s\n", pImportByName->Name);
                }
                pThunk++;
            }
        } else {
            PIMAGE_THUNK_DATA32 pThunk = (PIMAGE_THUNK_DATA32)((LPBYTE)lpBase + thunkOffset);
            while (pThunk->u1.AddressOfData != 0) {
                if (pThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG32) {
                    printf("    - Ordinal: %lu\n", pThunk->u1.Ordinal & 0xFFFF);
                } else {
                    DWORD nameDataOffset = RvaToOffset(pNtHdr, (DWORD)pThunk->u1.AddressOfData);
                    PIMAGE_IMPORT_BY_NAME pImportByName = (PIMAGE_IMPORT_BY_NAME)((LPBYTE)lpBase + nameDataOffset);
                    printf("    - %s\n", pImportByName->Name);
                }
                pThunk++;
            }
        }
        
        pImportDesc++;
    }
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printf("Usage: %s <path_to_pe_file>\n", argv[0]);
        return 1;
    }

    // 1. Открываем файл
    HANDLE hFile = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        printf("Could not open file.\n");
        return 1;
    }

    // 2. Создаем маппинг
    HANDLE hMapping = CreateFileMapping(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!hMapping) {
        CloseHandle(hFile);
        return 1;
    }

    // 3. Отображаем файл в память
    LPVOID lpBase = MapViewOfFile(hMapping, FILE_MAP_READ, 0, 0, 0);
    if (!lpBase) {
        CloseHandle(hMapping);
        CloseHandle(hFile);
        return 1;
    }

    // 4. Парсим DOS Header
    PIMAGE_DOS_HEADER pDosHdr = (PIMAGE_DOS_HEADER)lpBase;
    if (pDosHdr->e_magic != IMAGE_DOS_SIGNATURE) {
        printf("Error: Not a valid PE file (MZ signature missing).\n");
        goto cleanup;
    }

    // 5. Парсим NT Headers
    PIMAGE_NT_HEADERS pNtHdr = (PIMAGE_NT_HEADERS)((LPBYTE)lpBase + pDosHdr->e_lfanew);
    if (pNtHdr->Signature != IMAGE_NT_SIGNATURE) {
        printf("Error: Invalid PE signature.\n");
        goto cleanup;
    }

    // Определяем архитектуру
    printf("Architecture: ");
    if (pNtHdr->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        printf("x64 (PE32+)\n");
    } else if (pNtHdr->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        printf("x86 (PE32)\n");
    } else {
        printf("Unknown Magic: 0x%X\n", pNtHdr->OptionalHeader.Magic);
    }

    // 6. Секции
    printf("\n--- SECTIONS ---\n");
    printf("%-10s %-15s %-10s\n", "Name", "VirtAddr", "RawSize");
    
    // Получаем указатель на первую секцию (макрос из windows.h)
    PIMAGE_SECTION_HEADER pSection = IMAGE_FIRST_SECTION(pNtHdr);
    WORD numberOfSections = pNtHdr->FileHeader.NumberOfSections;

    for (WORD i = 0; i < numberOfSections; i++) {
        // Имя секции - это массив байт (не всегда null-terminated), поэтому используем %.8s
        printf("%-10.8s 0x%-13X %-10u\n", 
               pSection[i].Name, 
               pSection[i].VirtualAddress, 
               pSection[i].SizeOfRawData);
    }

    // 7. Импорты
    PrintImports(lpBase, pNtHdr);

cleanup:
    UnmapViewOfFile(lpBase);
    CloseHandle(hMapping);
    CloseHandle(hFile);
    return 0;
}

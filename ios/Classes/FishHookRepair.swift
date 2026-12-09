import Darwin
import Foundation
import MachO

/// 安全版 fishhook 符号重绑定修复（替代 `IOSSecuritySuite.denySymbolHook`）。
///
/// 背景：IOSSecuritySuite 2.2.0 的 `FishHookChecker.replaceSymbolAtImage` 存在
/// 两处内存安全缺陷，运行时触发 `EXC_BAD_ACCESS`：
/// 1. 遍历 `[dataCmd, dataConstCmd]` 时 section 头始终以 `dataCmd` 为基址计算，
///    处理 `__DATA_CONST` 段时越过 section 表读到垃圾 `addr`/`size`/`reserved1`，
///    拼出野指针（如 `slide + 垃圾 addr`）后解引用；
/// 2. 间接符号索引、符号表索引、字符串偏移均无边界校验，垃圾值直接参与指针运算。
///
/// 本实现对每个指针解引用做范围校验，任一镜像解析失败只跳过该镜像，
/// 不影响其他镜像与其他符号。API 约定与上游一致：符号名使用 C 符号名
/// （不含 Mach-O 前导下划线），例如 `dlsym` 而非 `_dlsym`。
///
/// ```swift
/// let result = FishHookRepair.denySymbolHook("dlsym")
/// print(result.repairedSlotCount) // > 0 表示恢复了被重绑定的指针槽
/// ```
///
/// 原始实现地址优先通过导出表（export trie）解析，全程只读 Mach-O 结构，
/// 不经过可能被 Hook 的导入函数；解析失败时回退 `dlsym`。与上游相同，
/// 仅处理 `__DATA` / `__DATA_CONST` 的符号指针段（arm64e 的 `__AUTH_CONST`
/// 带指针签名，不在处理范围内）。
enum FishHookRepair {
  struct RepairResult {
    /// 是否恢复了至少一个符号指针槽。
    let didRepair: Bool
    /// 实际恢复的符号指针槽数量。
    let repairedSlotCount: Int
    /// 解析出的原始实现地址。
    let originalAddress: UnsafeMutableRawPointer?
  }

  // MARK: - 常量（取值同 mach-o/loader.h）

  private static let pointerSize = MemoryLayout<UnsafeRawPointer>.size
  private static let sectionTypeMask: UInt32 = 0x000000FF
  private static let lazySymbolPointers: UInt32 = 0x7
  private static let nonLazySymbolPointers: UInt32 = 0x6
  private static let indirectSymbolLocal: UInt32 = 0x80000000
  private static let indirectSymbolAbsolute: UInt32 = 0x40000000
  private static let exportKindMask: UInt64 = 0x03
  private static let exportKindRegular: UInt64 = 0x00
  private static let exportKindThreadLocal: UInt64 = 0x01
  private static let exportKindAbsolute: UInt64 = 0x02
  private static let exportFlagStubAndResolver: UInt64 = 0x04
  private static let exportFlagReexport: UInt64 = 0x08
  private static let maxTrieDepth = 64

  // MARK: - 入口

  /// 把 [symbol] 在所有已加载镜像中的符号指针槽恢复为原始实现地址。
  ///
  /// - Parameter symbol: C 符号名（不含前导下划线），如 `dlsym`。
  /// - Returns: 修复结果；`originalAddress` 为 nil 表示无法解析该符号。
  @discardableResult
  static func denySymbolHook(_ symbol: String) -> RepairResult {
    let name = normalized(symbol)
    let target = Array(name.utf8)
    guard !target.isEmpty, let original = resolveOriginal(target, name: name) else {
      return RepairResult(didRepair: false, repairedSlotCount: 0, originalAddress: nil)
    }

    var repaired = 0
    let imageCount = _dyld_image_count()
    for index in 0..<imageCount {
      guard let image = _dyld_get_image_header(index) else { continue }
      let slide = Int(_dyld_get_image_vmaddr_slide(index))
      repaired += repairImage(image, slide: slide, target: target, original: original)
    }
    return RepairResult(
      didRepair: repaired > 0,
      repairedSlotCount: repaired,
      originalAddress: original
    )
  }

  private static func normalized(_ symbol: String) -> String {
    var name = symbol.trimmingCharacters(in: .whitespacesAndNewlines)
    if name.hasPrefix("_") {
      name.removeFirst()
    }
    return name
  }

  // MARK: - 原始地址解析

  private static func resolveOriginal(
    _ target: [UInt8],
    name: String
  ) -> UnsafeMutableRawPointer? {
    // 优先导出表解析：全程只读 Mach-O 结构，不经过可能被重绑定的导入函数，
    // 因此即使 dlsym 自身被 Hook 也能拿到真实实现地址。
    let imageCount = _dyld_image_count()
    for index in 0..<imageCount {
      guard let image = _dyld_get_image_header(index) else { continue }
      let slide = Int(_dyld_get_image_vmaddr_slide(index))
      if let address = exportTrieAddress(target: target, in: image, slide: slide) {
        return address
      }
    }
    // 回退：dlsym 返回导出实现地址，不受 fishhook 对符号指针槽篡改的影响。
    // RTLD_DEFAULT 是 C 宏，Swift 需显式构造（等价 ((void *) -2)）。
    guard let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2) else { return nil }
    return name.withCString { dlsym(rtldDefault, $0) }
  }

  private static func exportTrieAddress(
    target: [UInt8],
    in image: UnsafePointer<mach_header>,
    slide: Int
  ) -> UnsafeMutableRawPointer? {
    guard let layout = parseImage(image, slide: slide),
          let trieAddr = layout.exportTrieAddr,
          layout.exportTrieSize > 0
    else {
      return nil
    }
    guard let trie = UnsafePointer<UInt8>(bitPattern: trieAddr),
          let location = lookupExportTrie(
            target: target,
            nodeOffset: 0,
            trie: trie,
            size: layout.exportTrieSize,
            depth: 0
          )
    else {
      return nil
    }

    let (flags, value) = location
    guard flags & exportFlagReexport == 0, flags & exportFlagStubAndResolver == 0 else {
      return nil
    }
    switch flags & exportKindMask {
    case exportKindRegular, exportKindThreadLocal:
      // 普通导出：地址为相对镜像基址的偏移。
      return UnsafeMutableRawPointer(bitPattern: layout.header &+ Int(truncatingIfNeeded: value))
    case exportKindAbsolute:
      return UnsafeMutableRawPointer(bitPattern: Int(truncatingIfNeeded: value))
    default:
      return nil
    }
  }

  /// 遍历 export trie，返回命中节点的 (flags, value)。所有读取均限定在
  /// [trie, trie+size) 内，递归深度受限，畸形数据安全放弃。
  private static func lookupExportTrie(
    target: [UInt8],
    nodeOffset: Int,
    trie: UnsafePointer<UInt8>,
    size: Int,
    depth: Int
  ) -> (flags: UInt64, value: UInt64)? {
    guard depth <= maxTrieDepth, nodeOffset >= 0, nodeOffset < size else {
      return nil
    }
    let end = trie.advanced(by: size)
    var ptr = trie.advanced(by: nodeOffset)

    guard let terminalSize = readULEB128(ptr: &ptr, end: end),
          terminalSize <= UInt64(size)
    else {
      return nil
    }
    let terminalEnd = ptr.advanced(by: Int(truncatingIfNeeded: terminalSize))
    guard terminalEnd <= end else { return nil }

    if terminalSize > 0 && target.isEmpty {
      var terminal = ptr
      guard let flags = readULEB128(ptr: &terminal, end: terminalEnd) else { return nil }
      guard flags & exportFlagReexport == 0, flags & exportFlagStubAndResolver == 0 else {
        return nil
      }
      guard let value = readULEB128(ptr: &terminal, end: terminalEnd) else { return nil }
      return (flags, value)
    }

    var children = terminalEnd
    guard let childCount = readULEB128(ptr: &children, end: end), childCount <= 0x10000 else {
      return nil
    }
    for _ in 0..<childCount {
      var labelEnd = children
      while labelEnd < end, labelEnd.pointee != 0 {
        labelEnd = labelEnd.advanced(by: 1)
      }
      guard labelEnd < end else { return nil }
      let label = [UInt8](
        UnsafeBufferPointer(start: children, count: labelEnd - children)
      )
      var childOffsetPtr = labelEnd.advanced(by: 1)
      guard let childOffset = readULEB128(ptr: &childOffsetPtr, end: end) else {
        return nil
      }
      children = childOffsetPtr

      if matchesPrefix(target: target, prefix: label),
         childOffset <= UInt64(size),
         let found = lookupExportTrie(
           target: Array(target.dropFirst(label.count)),
           nodeOffset: Int(truncatingIfNeeded: childOffset),
           trie: trie,
           size: size,
           depth: depth + 1
         ) {
        return found
      }
    }
    return nil
  }

  private static func matchesPrefix(target: [UInt8], prefix: [UInt8]) -> Bool {
    guard target.count >= prefix.count else { return false }
    for (index, byte) in prefix.enumerated() where target[index] != byte {
      return false
    }
    return true
  }

  private static func readULEB128(
    ptr: inout UnsafePointer<UInt8>,
    end: UnsafePointer<UInt8>
  ) -> UInt64? {
    var result: UInt64 = 0
    var shift: UInt64 = 0
    while ptr < end {
      let byte = ptr.pointee
      ptr = ptr.advanced(by: 1)
      result |= UInt64(byte & 0x7F) << shift
      if byte & 0x80 == 0 {
        return result
      }
      shift += 7
      guard shift < 64 else { return nil }
    }
    return nil
  }

  // MARK: - 镜像解析

  private struct ImageLayout {
    let header: Int
    let linkeditVMStart: Int
    let linkeditVMEnd: Int
    let symtabAddr: Int?
    let nsyms: Int
    let strtabAddr: Int?
    let strsize: Int
    let indirectAddr: Int?
    let nindirect: Int
    let exportTrieAddr: Int?
    let exportTrieSize: Int
    /// (段虚拟范围, section 表运行时地址, section 数量, 是否 __DATA_CONST)
    let segments: [(vmStart: Int, vmEnd: Int, sectionsAddr: Int, nsects: Int, isDataConst: Bool)]
  }

  /// 安全解析镜像 load commands：单条命令的全部字段读取都被
  /// `sizeofcmds` 范围与 `cmdsize` 校验约束，畸形数据直接放弃该镜像。
  private static func parseImage(
    _ image: UnsafePointer<mach_header>,
    slide: Int
  ) -> ImageLayout? {
    guard image.pointee.magic == MH_MAGIC_64 else { return nil }
    let header64 = UnsafeRawPointer(image).assumingMemoryBound(to: mach_header_64.self)
    let ncmds = Int(truncatingIfNeeded: header64.pointee.ncmds)
    let sizeofcmds = Int(truncatingIfNeeded: header64.pointee.sizeofcmds)
    guard ncmds > 0, sizeofcmds > 0 else { return nil }

    let headerAddr = Int(bitPattern: UnsafeRawPointer(image))
    let commandsStart = UnsafeRawPointer(image).advanced(by: MemoryLayout<mach_header_64>.size)
    let commandsEnd = commandsStart.advanced(by: sizeofcmds)
    var cursor = commandsStart

    var linkeditVMAddr: UInt64?
    var linkeditVMSize: UInt64?
    var linkeditFileOff: UInt64?
    var symtab: (symoff: UInt32, nsyms: UInt32, stroff: UInt32, strsize: UInt32)?
    var indirect: (offset: UInt32, count: UInt32)?
    var exportTrie: (offset: UInt32, size: UInt32)?
    var segments: [(vmStart: Int, vmEnd: Int, sectionsAddr: Int, nsects: Int, isDataConst: Bool)] = []

    for _ in 0..<ncmds {
      guard cursor.advanced(by: MemoryLayout<load_command>.size) <= commandsEnd else {
        return nil
      }
      let command = cursor.assumingMemoryBound(to: load_command.self).pointee
      let cmdSize = Int(truncatingIfNeeded: command.cmdsize)
      guard cmdSize >= MemoryLayout<load_command>.size,
            cursor.advanced(by: cmdSize) <= commandsEnd
      else {
        return nil
      }

      switch command.cmd {
      case UInt32(LC_SEGMENT_64):
        guard cmdSize >= MemoryLayout<segment_command_64>.size else { return nil }
        let segment = cursor.assumingMemoryBound(to: segment_command_64.self).pointee
        let name = segmentName(segment)
        let nsects = Int(truncatingIfNeeded: segment.nsects)
        guard nsects >= 0,
              MemoryLayout<segment_command_64>.size
                + nsects * MemoryLayout<section_64>.size <= cmdSize
        else {
          return nil
        }
        let vmStart = Int(truncatingIfNeeded: segment.vmaddr) &+ slide
        let vmEnd = vmStart &+ Int(truncatingIfNeeded: segment.vmsize)
        if name == "__LINKEDIT" {
          linkeditVMAddr = segment.vmaddr
          linkeditVMSize = segment.vmsize
          linkeditFileOff = segment.fileoff
        } else if name == "__DATA" || name == "__DATA_CONST" {
          let sectionsAddr = Int(bitPattern: cursor)
            &+ MemoryLayout<segment_command_64>.size
          segments.append((vmStart, vmEnd, sectionsAddr, nsects, name == "__DATA_CONST"))
        }

      case UInt32(LC_SYMTAB):
        guard cmdSize >= MemoryLayout<symtab_command>.size else { return nil }
        let cmd = cursor.assumingMemoryBound(to: symtab_command.self).pointee
        symtab = (cmd.symoff, cmd.nsyms, cmd.stroff, cmd.strsize)

      case UInt32(LC_DYSYMTAB):
        guard cmdSize >= MemoryLayout<dysymtab_command>.size else { return nil }
        let cmd = cursor.assumingMemoryBound(to: dysymtab_command.self).pointee
        indirect = (cmd.indirectsymoff, cmd.nindirectsyms)

      case UInt32(LC_DYLD_INFO), UInt32(LC_DYLD_INFO_ONLY):
        guard cmdSize >= MemoryLayout<dyld_info_command>.size else { return nil }
        let cmd = cursor.assumingMemoryBound(to: dyld_info_command.self).pointee
        if cmd.export_size > 0 {
          exportTrie = (cmd.export_off, cmd.export_size)
        }

      case UInt32(LC_DYLD_EXPORTS_TRIE):
        guard cmdSize >= MemoryLayout<linkedit_data_command>.size else { return nil }
        let cmd = cursor.assumingMemoryBound(to: linkedit_data_command.self).pointee
        if cmd.datasize > 0 {
          exportTrie = (cmd.dataoff, cmd.datasize)
        }

      default:
        break
      }
      cursor = cursor.advanced(by: cmdSize)
    }

    guard let linkeditVMAddr, let linkeditVMSize, let linkeditFileOff else {
      return nil
    }
    let linkeditVMStart = Int(truncatingIfNeeded: linkeditVMAddr) &+ slide
    let linkeditVMEnd = linkeditVMStart &+ Int(truncatingIfNeeded: linkeditVMSize)
    let linkeditFileBase = linkeditVMStart &- Int(truncatingIfNeeded: linkeditFileOff)

    // 表地址统一换算为运行时地址，并校验完整落在 __LINKEDIT 映射范围内。
    func mapped(_ fileOffset: UInt32, byteCount: Int) -> Int? {
      guard byteCount > 0 else { return nil }
      let address = linkeditFileBase &+ Int(truncatingIfNeeded: fileOffset)
      guard address >= linkeditVMStart, address &+ byteCount <= linkeditVMEnd else {
        return nil
      }
      return address
    }

    var symtabAddr: Int?
    var nsyms = 0
    var strtabAddr: Int?
    var strsize = 0
    if let symtab {
      nsyms = Int(truncatingIfNeeded: symtab.nsyms)
      symtabAddr = mapped(symtab.symoff, byteCount: nsyms * MemoryLayout<nlist_64>.size)
      strsize = Int(truncatingIfNeeded: symtab.strsize)
      strtabAddr = mapped(symtab.stroff, byteCount: strsize)
    }
    var indirectAddr: Int?
    var nindirect = 0
    if let indirect {
      nindirect = Int(truncatingIfNeeded: indirect.count)
      indirectAddr = mapped(
        indirect.offset,
        byteCount: nindirect * MemoryLayout<UInt32>.size
      )
    }
    var exportTrieAddr: Int?
    var exportTrieSize = 0
    if let exportTrie {
      exportTrieSize = Int(truncatingIfNeeded: exportTrie.size)
      exportTrieAddr = mapped(exportTrie.offset, byteCount: exportTrieSize)
    }

    return ImageLayout(
      header: headerAddr,
      linkeditVMStart: linkeditVMStart,
      linkeditVMEnd: linkeditVMEnd,
      symtabAddr: symtabAddr,
      nsyms: nsyms,
      strtabAddr: strtabAddr,
      strsize: strsize,
      indirectAddr: indirectAddr,
      nindirect: nindirect,
      exportTrieAddr: exportTrieAddr,
      exportTrieSize: exportTrieSize,
      segments: segments
    )
  }

  private static func segmentName(_ segment: segment_command_64) -> String {
    var name = segment.segname
    return withUnsafePointer(to: &name) { pointer in
      pointer.withMemoryRebound(to: UInt8.self, capacity: 16) { bytes in
        let buffer = UnsafeBufferPointer(start: bytes, count: 16)
        let end = buffer.firstIndex(of: 0) ?? buffer.endIndex
        return String(decoding: buffer[..<end], as: UTF8.self)
      }
    }
  }

  // MARK: - 指针槽修复

  private static func repairImage(
    _ image: UnsafePointer<mach_header>,
    slide: Int,
    target: [UInt8],
    original: UnsafeMutableRawPointer
  ) -> Int {
    guard let layout = parseImage(image, slide: slide),
          let symtabAddr = layout.symtabAddr,
          let strtabAddr = layout.strtabAddr,
          let indirectAddr = layout.indirectAddr
    else {
      return 0
    }
    guard let symtab = UnsafePointer<nlist_64>(bitPattern: symtabAddr),
          let strtab = UnsafePointer<UInt8>(bitPattern: strtabAddr),
          let indirect = UnsafePointer<UInt32>(bitPattern: indirectAddr)
    else {
      return 0
    }

    // Mach-O 符号表名称带前导下划线，与 C 符号名约定对应。
    let storedName = [UInt8(ascii: "_")] + target
    var repaired = 0

    for segment in layout.segments {
      for sectionIndex in 0..<segment.nsects {
        let sectionAddr = segment.sectionsAddr
          &+ sectionIndex * MemoryLayout<section_64>.size
        guard let sectionPointer = UnsafePointer<section_64>(bitPattern: sectionAddr) else {
          continue
        }
        let section = sectionPointer.pointee
        let sectionType = section.flags & sectionTypeMask
        guard sectionType == lazySymbolPointers
          || sectionType == nonLazySymbolPointers
        else {
          continue
        }

        let slotCount = Int(truncatingIfNeeded: section.size) / pointerSize
        guard slotCount > 0 else { continue }
        let firstIndirect = Int(truncatingIfNeeded: section.reserved1)
        guard firstIndirect >= 0,
              firstIndirect <= layout.nindirect,
              slotCount <= layout.nindirect - firstIndirect
        else {
          continue
        }
        let sectionVM = slide &+ Int(truncatingIfNeeded: section.addr)
        guard sectionVM >= segment.vmStart,
              sectionVM &+ slotCount * pointerSize <= segment.vmEnd
        else {
          continue
        }

        for slotIndex in 0..<slotCount {
          let rawIndex = indirect[firstIndirect + slotIndex]
          // INDIRECT_SYMBOL_ABS / LOCAL（含组合值）不指向符号表。
          guard rawIndex & (indirectSymbolLocal | indirectSymbolAbsolute) == 0 else {
            continue
          }
          let symbolIndex = Int(truncatingIfNeeded: rawIndex)
          guard symbolIndex >= 0, symbolIndex < layout.nsyms else { continue }

          let entry = symtab.advanced(by: symbolIndex).pointee
          let stringOffset = Int(truncatingIfNeeded: entry.n_un.n_strx)
          guard stringOffset > 0,
                symbolNameMatches(
                  strtab: strtab,
                  strsize: layout.strsize,
                  stringOffset: stringOffset,
                  expected: storedName
                )
          else {
            continue
          }

          let slotAddress = sectionVM &+ slotIndex * pointerSize
          guard let slot = UnsafeMutablePointer<UnsafeMutableRawPointer?>(
            bitPattern: slotAddress
          ) else {
            continue
          }
          // 已是原始绑定则无需触碰页面。
          if slot.pointee == original { continue }
          if writeSlot(slot, value: original, restoreReadOnly: segment.isDataConst) {
            repaired += 1
          }
        }
      }
    }
    return repaired
  }

  /// 有界字符串比较：期望名称以 NUL 结尾且完整落在字符串表范围内。
  private static func symbolNameMatches(
    strtab: UnsafePointer<UInt8>,
    strsize: Int,
    stringOffset: Int,
    expected: [UInt8]
  ) -> Bool {
    guard expected.count < strsize - stringOffset else { return false }
    for (index, byte) in expected.enumerated()
    where strtab[stringOffset + index] != byte {
      return false
    }
    return strtab[stringOffset + expected.count] == 0
  }

  /// 按页开放写权限后写入指针，随后恢复原保护：
  /// `__DATA_CONST` 页恢复只读，`__DATA` 页恢复可写（同页的其他
  /// lazy symbol pointer 仍需可写以完成后续绑定）。
  private static func writeSlot(
    _ slot: UnsafeMutablePointer<UnsafeMutableRawPointer?>,
    value: UnsafeMutableRawPointer,
    restoreReadOnly: Bool
  ) -> Bool {
    let pageSize = Int(getpagesize())
    let slotAddress = Int(bitPattern: UnsafeRawPointer(slot))
    let pageStart = slotAddress & ~(pageSize - 1)
    let protect = vm_protect(
      mach_task_self_,
      vm_address_t(UInt(bitPattern: pageStart)),
      vm_size_t(UInt(bitPattern: pageSize)),
      0,
      VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY
    )
    guard protect == KERN_SUCCESS else { return false }
    slot.pointee = value
    let restore = restoreReadOnly
      ? VM_PROT_READ | VM_PROT_COPY
      : VM_PROT_READ | VM_PROT_WRITE
    _ = vm_protect(
      mach_task_self_,
      vm_address_t(UInt(bitPattern: pageStart)),
      vm_size_t(UInt(bitPattern: pageSize)),
      0,
      restore
    )
    return true
  }
}

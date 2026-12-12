# 构建和验证

SDK 子模块固定在 `79360fea0b395228b98352687bac3630862b2fae`。GCC 15.2.0 的下载地址和 SHA-256 在 SDK 的工具链脚本里固定。两帧图标已从验证过的 BDA 导出为 72 × 90 的 PNG。构建默认读取这两帧。要重新排版图标，可用 `build.py --icon-font <GBK 字形字体>` 从原图和「三盘USB」名称生成两帧。

`profiles/v320.json` 记录两套已核对固件的区域长度和指纹。切换 RAM 中的卷映射时，应用先核对原厂代码并在内存里暂存待改写的值，写入校验失败时会还原暂存值。包内含安装器和应用 BDA。

有对应机型的原厂 V3.20 一卡恢复 ZIP 时，可用下面的命令在本机复验。

```powershell
python -m pip install -r requirements-verify.txt
python build.py --toolchain "$h2Toolchain" --firmware "$h2RecoveryZip"
python build_sd.py --toolchain "$h2Toolchain" --release-tag v0.1.0
python verify.py --firmware "$h2RecoveryZip"
python verify_sd.py --firmware "$h2RecoveryZip"
```

两版 V3.20 都用 Unicorn 执行了原厂 SD 恢复入口、BDA 加载、FAT 安装和桌面应用扫描。测试检查了目录浏览、复制、回读校验、同名跳过，以及退出安装器后的重启流程。三盘 USB 模拟验证覆盖直接连接、首次复位时的 512／64 字节包长和发送 DMA、三个 LUN 的读写以及无 SD 卡时的行为。控制器、介质和界面由测试环境建模。

[已验证 BDA 的 SHA-256](verified-release.json) 供 Release 构建核对。v0.1.0 的 ZIP 尚待整包真机安装验证。

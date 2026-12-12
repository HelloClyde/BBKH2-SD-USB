# H2 SD 应用安装与三盘USB

适用于步步高 @ibox H2 V3.20 的 JZ4720 NAND 和 JZ4750L eMMC 两版。借助 H2 开机时的 SD 系统恢复入口，浏览 SD 卡里的 BDA 并安装到 A 盘。设备上的「三盘USB」可直接进入 USB 存储模式，电脑可以读写 A 盘、B 盘和 SD 卡。

<img src="assets/usb-normal.png" alt="三盘USB 图标" width="72" height="90">

## 用 SD 卡安装

1. 从 [Release 下载页](https://github.com/HelloClyde/BBKH2-SD-USB/releases) 下载 `BBKH2-SD-USB.zip`，**直接解压到 SD 卡根目录**。解压后，根目录应有如下文件。

   ```text
   程序/
     H2_系统恢复.bda
     三盘USB.bda
   ```

2. 插卡开机，在「是否从存储卡恢复系统？」提示中选「是」，进入 SD 应用安装器。
3. 选中 `三盘USB.bda`，点「打开/安装」并确认。安装完成后点「完成」，H2 会重启。再次出现恢复提示时选「否」。
4. 在 H2 桌面打开底部写着「三盘USB」的图标。USB 线可以在打开前或打开后接到电脑。有 SD 卡时显示 A、B、SD 三卷，无卡时显示 A、B 两卷。

要安装其他 BDA，可把文件放入 SD 卡的 `程序` 目录，或在安装器中切换到相应文件夹。文件会复制到 `A:\应用\程序`。安装器遇到同名文件会提示并跳过。

## 从源码构建

开发者需要该仓库及其 [H2 SDK 子模块](https://github.com/HelloClyde/BBKH2-bda-sdk) 的读取权限。使用 Python 3.9 以上，在仓库根目录执行下面的 PowerShell 命令。

```powershell
git submodule update --init
python -m pip install -r requirements-build.txt
$h2Toolchain = ./sdk/scripts/setup-toolchain.ps1
python build.py --toolchain "$h2Toolchain"
python build_sd.py --toolchain "$h2Toolchain"
```

成品为 `dist/BBKH2-SD-USB.zip`。构建使用已核对的固件指纹配置，固件恢复包只用于本地模拟验证。

- [构建和真机验证范围](docs/validation.md)
- [许可证](LICENSE) · [来源与署名](NOTICE)

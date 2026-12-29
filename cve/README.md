# WitchTrial CVE / nuclei-templates 库

全库是官方 `nuclei-templates` 的 `http/cves`（按年，不精选），安装位置：

```text
/root/nuclei-templates/http/cves
```

不要 `ls` 整棵目录树，也不要对全库跑 `nuclei`。只按产品/编号定位单条 YAML：

```bash
witchtrial-cve                         # 打印库路径和用法
witchtrial-cve sharepoint              # 产品/关键字查找（文件名优先，其次内容）
witchtrial-cve CVE-2025-53770          # 按 CVE 编号查找并打印 YAML 头部
grep -Ril sharepoint /root/nuclei-templates/http/cves /opt/witchtrial/cve-poc/nuclei
nuclei -duc -u http://TARGET -t <上方找到的单条 yaml 路径>
```

- 识别到产品/版本/框架后，优先执行 `witchtrial-cve "<product>"` 或 `witchtrial-cve CVE-YYYY-NNNNN`。
- 把匹配到的 YAML 当请求样例，优先用 `curl` / Python 复现；只有复杂请求才用单条 `nuclei -duc -u <target> -t <yaml>`。
- extras（手写补充模板）放在 `/opt/witchtrial/cve-poc/nuclei`；没有手写条目时该目录为空。
- 打法与注意事项见 skill `web/cve-nuclei-repro`。

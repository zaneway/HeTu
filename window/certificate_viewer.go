package window

import (
	"HeTu/helper"
	"HeTu/util"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	. "github.com/zaneway/cain-go/x509"
)

// 构造解析证书核心图形模块（分栏速览 + 内嵌交互式 ASN.1 语法树 + 经典平铺总览三合一，完整兼容抗量子证书与增量证书描述符）
func CertificateStructure(input *widget.Entry) *fyne.Container {
	statusLabel := widget.NewLabel("💡 支持 PEM / Base64 / Hex 单证书或 PKCS#7 证书链，提供「分栏速览」与「内嵌 ASN.1 语法树」双视角")
	statusLabel.TextStyle = fyne.TextStyle{Italic: true}
	progressBar := widget.NewProgressBar()
	progressBar.Hide()

	certSelectorBar := container.NewVBox()
	certSelectorBar.Hide()

	resultHolder := container.NewStack(
		container.NewCenter(widget.NewLabel("请输入证书数据后点击「确认」或点击「选择证书文件」开始解析")),
	)

	renderSingleCertificateTabs := func(cert *helper.ParsedCertificate) fyne.CanvasObject {
		// 懒加载容器：首次解析仅渲染当前可见的「分栏速览」，避免主线程同步排版隐藏页签导致卡顿
		asn1Host := container.NewStack(container.NewCenter(widget.NewLabel("正在准备 ASN.1 语法树...")))
		flatHost := container.NewStack(container.NewCenter(widget.NewLabel("正在构建平铺总览...")))

		var asn1Explorer *ASN1ExplorerController
		asn1Loading := false
		flatLoaded := false
		pendingJumpOID := ""

		ensureASN1Loaded := func(targetOID string) {
			if targetOID != "" {
				pendingJumpOID = targetOID
			}
			if asn1Explorer != nil {
				if pendingJumpOID != "" {
					asn1Explorer.SelectOID(pendingJumpOID)
					pendingJumpOID = ""
				}
				return
			}
			if asn1Loading {
				return
			}
			asn1Loading = true
			go func() {
				asn1Root := helper.ParseAsn1(cert.RawDER)
				fyne.Do(func() {
					exp := NewASN1Explorer(asn1Root, len(cert.RawDER))
					asn1Explorer = exp
					asn1Host.RemoveAll()
					asn1Host.Add(exp.Container)
					asn1Host.Refresh()
					if pendingJumpOID != "" {
						exp.SelectOID(pendingJumpOID)
						pendingJumpOID = ""
					}
				})
			}()
		}

		ensureFlatLoaded := func() {
			if flatLoaded {
				return
			}
			flatLoaded = true
			flatBox := container.NewVBox()
			keys, values, rawCopyMap := buildParsedCertificateDetail(cert)
			showCertificateDetailWithRawCopy(keys, values, rawCopyMap, flatBox)
			if len(cert.ExtensionDetails) > 0 {
				extKeys, extValues := buildParsedCertificateExtensions(cert)
				showCertificateExtensions(extKeys, extValues, flatBox)
			}
			flatHost.RemoveAll()
			flatHost.Add(container.NewScroll(flatBox))
			flatHost.Refresh()
		}

		asn1Tab := container.NewTabItemWithIcon("🌳 证书 ASN.1 语法树", theme.ZoomInIcon(), asn1Host)
		flatTab := container.NewTabItemWithIcon("📄 平铺总览", theme.DocumentIcon(), flatHost)

		var appTabs *container.AppTabs
		splitInspector := buildCertSplitInspector(cert, func(extOID string) {
			if appTabs != nil {
				appTabs.Select(asn1Tab)
			}
			ensureASN1Loaded(extOID)
		})
		splitTab := container.NewTabItemWithIcon("📋 分栏速览 (推荐)", theme.ListIcon(), splitInspector)

		appTabs = container.NewAppTabs(splitTab, asn1Tab, flatTab)
		appTabs.OnSelected = func(ti *container.TabItem) {
			if ti == asn1Tab {
				ensureASN1Loaded("")
			} else if ti == flatTab {
				ensureFlatLoaded()
			}
		}
		return appTabs
	}

	renderParsedContainer := func(containerInfo *helper.DecodedCertContainer) {
		fyne.Do(func() {
			statusLabel.SetText("正在解析证书结构、抗量子密钥与扩展项...")
			progressBar.SetValue(0.6)
		})

		parsedCerts := make([]*helper.ParsedCertificate, 0, len(containerInfo.CertificatesDER))
		for idx, certDER := range containerInfo.CertificatesDER {
			parsed, parseErr := helper.ParseCertificateDetailed(certDER)
			if parseErr != nil {
				fyne.Do(func() {
					progressBar.Hide()
					dialog.ShowError(fmt.Errorf("第 %d 张证书解析失败: %v", idx+1, parseErr), fyne.CurrentApp().Driver().AllWindows()[0])
					statusLabel.SetText("证书解析失败")
				})
				return
			}
			parsedCerts = append(parsedCerts, parsed)
		}

		fyne.Do(func() {
			progressBar.Hide()
			certSelectorBar.RemoveAll()

			if len(parsedCerts) == 1 {
				certSelectorBar.Hide()
				cert := parsedCerts[0]
				statusLabel.SetText(fmt.Sprintf("✅ 解析成功：%s | 公钥: %s | 扩展: %d 项",
					cert.Subject, cert.PublicKey.Summary, len(cert.ExtensionDetails)))
				resultHolder.RemoveAll()
				resultHolder.Add(renderSingleCertificateTabs(cert))
				resultHolder.Refresh()
				return
			}

			// 多证书容器：提供顶部下拉框一键切换查看每张证书的分栏详情与 ASN.1 树
			options := make([]string, len(parsedCerts))
			optionToIndex := make(map[string]int, len(parsedCerts))
			for i, c := range parsedCerts {
				role := "终端实体"
				if c.IsCA {
					if c.Subject == c.Issuer {
						role = "根 CA"
					} else {
						role = "中间 CA"
					}
				}
				opt := fmt.Sprintf("证书 #%d [%s] — %s (%s)", i+1, role, c.Subject, c.PublicKey.Summary)
				options[i] = opt
				optionToIndex[opt] = i
			}

			selector := widget.NewSelect(options, func(selected string) {
				if idx, ok := optionToIndex[selected]; ok {
					resultHolder.RemoveAll()
					resultHolder.Add(renderSingleCertificateTabs(parsedCerts[idx]))
					resultHolder.Refresh()
				}
			})
			certSelectorBar.Add(container.NewBorder(
				nil, nil,
				widget.NewLabelWithStyle(fmt.Sprintf("📦 %s (共 %d 张证书):", containerInfo.Format, len(parsedCerts)), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
				nil,
				selector,
			))
			certSelectorBar.Show()
			statusLabel.SetText(fmt.Sprintf("✅ 已解析容器 %s，共包含 %d 张证书，可通过下方下拉框切换查看", containerInfo.Format, len(parsedCerts)))
			selector.SetSelected(options[0])
		})
	}

	confirm := widget.NewButtonWithIcon("确认", theme.ConfirmIcon(), func() {
		inputCert := strings.TrimSpace(input.Text)
		if inputCert == "" {
			dialog.ShowError(fmt.Errorf("请输入证书数据"), fyne.CurrentApp().Driver().AllWindows()[0])
			return
		}

		go func() {
			util.GetHistoryDB().AddHistory("🏆 证书解析", inputCert)
			if historyManager := GetGlobalHistoryManager(); historyManager != nil {
				fyne.Do(func() {
					historyManager.LoadHistoryForTab("🏆 证书解析")
				})
			}
		}()

		statusLabel.SetText("正在解码证书容器...")
		progressBar.Show()
		progressBar.SetValue(0.2)

		go func() {
			containerInfo, err := helper.DecodeCertificateContainer(inputCert)
			if err != nil {
				fyne.Do(func() {
					progressBar.Hide()
					dialog.ShowError(fmt.Errorf("证书数据解码失败:\n%v", err), fyne.CurrentApp().Driver().AllWindows()[0])
					statusLabel.SetText("数据解码失败")
				})
				return
			}
			renderParsedContainer(containerInfo)
		}()
	})

	selectFileBtn := buildButton("选择证书文件", theme.FolderOpenIcon(), func() {
		win := fyne.CurrentApp().Driver().AllWindows()[0]
		fileDialog := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil {
				dialog.ShowError(fmt.Errorf("打开文件失败: %v", err), win)
				return
			}
			if reader == nil {
				return
			}
			defer reader.Close()

			data := make([]byte, 0, 4096)
			buf := make([]byte, 4096)
			for {
				n, readErr := reader.Read(buf)
				if n > 0 {
					data = append(data, buf[:n]...)
				}
				if readErr != nil {
					break
				}
			}

			if util.IsASCIIOrChinese(data) {
				input.SetText(string(data))
			} else {
				input.SetText(util.Base64EncodeToString(data))
			}

			statusLabel.SetText("正在解析所选证书文件...")
			progressBar.Show()
			progressBar.SetValue(0.2)

			go func() {
				containerInfo, decErr := helper.DecodeBinaryCertContainer(data)
				if decErr != nil {
					fyne.Do(func() {
						progressBar.Hide()
						dialog.ShowError(fmt.Errorf("解析证书文件失败:\n%v", decErr), win)
						statusLabel.SetText("文件解析失败")
					})
					return
				}
				renderParsedContainer(containerInfo)
			}()
		}, win)
		fileDialog.SetFilter(storage.NewExtensionFileFilter([]string{".cer", ".crt", ".der", ".pem", ".p7b", ".p7c"}))
		fileDialog.Show()
	})

	clear := buildButton("清除", theme.CancelIcon(), func() {
		input.SetText("")
		certSelectorBar.Hide()
		resultHolder.RemoveAll()
		resultHolder.Add(container.NewCenter(widget.NewLabel("请输入证书数据后点击「确认」或点击「选择证书文件」开始解析")))
		resultHolder.Refresh()
		statusLabel.SetText("💡 支持 PEM / Base64 / Hex 单证书或 PKCS#7 证书链，提供「分栏速览」与「内嵌 ASN.1 语法树」双视角")
		progressBar.Hide()
	})

	allButton := container.New(layout.NewGridLayout(3), confirm, selectFileBtn, clear)
	topArea := container.NewVBox(
		allButton,
		statusLabel,
		progressBar,
		certSelectorBar,
		widget.NewSeparator(),
	)

	return container.NewBorder(topArea, nil, nil, nil, resultHolder)
}

type certInspectorItem struct {
	title       string
	shortValue  string
	fullText    string
	rawHex      string
	oid         string
	isExtension bool
	isCritical  bool
}

// buildCertSplitInspector 构造仿 Windows / CertGlass 的左列表 + 右详情分栏证书检查器
func buildCertSplitInspector(cert *helper.ParsedCertificate, onJumpToASN1 func(oid string)) fyne.CanvasObject {
	var allItems []certInspectorItem

	addBasic := func(title, shortVal, fullVal, rawHex, oid string) {
		if fullVal == "" {
			fullVal = shortVal
		}
		allItems = append(allItems, certInspectorItem{
			title:      title,
			shortValue: shortVal,
			fullText:   fullVal,
			rawHex:     rawHex,
			oid:        oid,
		})
	}

	nbStr := util.ToBeijingTime(cert.NotBefore).Format(util.DateTime) + " (CST)"
	naStr := util.ToBeijingTime(cert.NotAfter).Format(util.DateTime) + " (CST)"
	spkiB64 := base64.StdEncoding.EncodeToString(cert.PublicKey.RawSPKI)

	addBasic("📌 版本 (Version)", fmt.Sprintf("v%d", cert.Version), fmt.Sprintf("X.509 版本: v%d", cert.Version), "", "")
	addBasic("🔢 序列号 (SerialNumber)", cert.SerialNumberHex,
		fmt.Sprintf("十六进制小写: %s\n十六进制大写: %s\n分组展示:\n%s",
			strings.ToLower(cert.SerialNumberHex), strings.ToUpper(cert.SerialNumberHex), helper.FormatHexBlock(cert.SerialNumberBytes, false)),
		cert.SerialNumberHex, "")
	addBasic("👤 主体 (Subject)", cert.Subject, "主体专有名称 (Subject DN):\n"+cert.Subject, hex.EncodeToString(cert.RawSubject), "")
	addBasic("🏛️ 颁发者 (Issuer)", cert.Issuer, "颁发者专有名称 (Issuer DN):\n"+cert.Issuer, hex.EncodeToString(cert.RawIssuer), "")
	addBasic("🕒 生效时间 (NotBefore)", nbStr, nbStr, "", "")
	addBasic("🕒 失效时间 (NotAfter)", naStr, naStr, "", "")
	addBasic("✍️ 签名算法 (SignatureAlg)", cert.SignatureAlgorithm.Display,
		fmt.Sprintf("签名算法: %s\nOID: %s", cert.SignatureAlgorithm.Name, cert.SignatureAlgorithm.OID),
		"", cert.SignatureAlgorithm.OID)
	addBasic("🔐 公钥算法 (PublicKeyAlg)", cert.PublicKeyAlgorithm.Display,
		fmt.Sprintf("公钥算法: %s\nOID: %s", cert.PublicKeyAlgorithm.Name, cert.PublicKeyAlgorithm.OID),
		"", cert.PublicKeyAlgorithm.OID)
	addBasic("🔑 公钥信息 (PublicKey)", cert.PublicKey.Summary,
		fmt.Sprintf("公钥摘要: %s\nSPKI (Base64):\n%s\n\n%s", cert.PublicKey.Summary, spkiB64, cert.PublicKey.ExtraDetail),
		hex.EncodeToString(cert.PublicKey.KeyBytes), cert.PublicKeyAlgorithm.OID)
	addBasic("🔏 签名值 (Signature)", fmt.Sprintf("%d 字节", len(cert.SignatureBytes)),
		fmt.Sprintf("签名长度: %d 字节\n\n%s", len(cert.SignatureBytes), helper.FormatHexBlockPreview(cert.SignatureBytes, 512, false)),
		hex.EncodeToString(cert.SignatureBytes), "")
	addBasic("🆔 指纹 (SHA-256 / SHA-1)", cert.SHA256Fingerprint,
		fmt.Sprintf("SHA-256 指纹:\n  %s\n\nSHA-1 指纹:\n  %s", cert.SHA256Fingerprint, cert.SHA1Fingerprint),
		strings.ToLower(cert.SHA256Fingerprint), "")

	if len(cert.Diagnostics) > 0 {
		addBasic("ℹ️ 解析说明", fmt.Sprintf("%d 条提示", len(cert.Diagnostics)), strings.Join(cert.Diagnostics, "\n\n"), "", "")
	}

	for _, ext := range cert.ExtensionDetails {
		icon := "🧩"
		if ext.OID == "1.2.156.112562.2.3.2.4" || ext.OID == "2.16.840.1.114027.80.6.1" {
			icon = "🧬"
		} else if ext.Critical {
			icon = "⚠️"
		}
		critPrefix := ""
		if ext.Critical {
			critPrefix = "[关键] "
		}
		nameTitle := ext.ChineseName
		if ext.Status == helper.ExtensionRawOnly && ext.ChineseName == "未知扩展" {
			nameTitle = ext.OID
		}
		title := fmt.Sprintf("%s %s%s", icon, critPrefix, nameTitle)

		var detailText strings.Builder
		detailText.WriteString(fmt.Sprintf("扩展名称: %s (%s)\nOID: %s | 关键扩展 (Critical): %v\n摘要: %s\n",
			ext.ChineseName, ext.EnglishName, ext.OID, ext.Critical, ext.Summary))
		if ext.FormattedText != "" {
			detailText.WriteString("\n" + ext.FormattedText)
		}

		allItems = append(allItems, certInspectorItem{
			title:       title,
			shortValue:  ext.Summary,
			fullText:    detailText.String(),
			rawHex:      hex.EncodeToString(ext.RawValue),
			oid:         ext.OID,
			isExtension: true,
			isCritical:  ext.Critical,
		})
	}

	filtered := make([]certInspectorItem, len(allItems))
	copy(filtered, allItems)

	detailHeader := widget.NewLabel("选择左侧字段查看完整解析详情")
	detailHeader.TextStyle = fyne.TextStyle{Bold: true}
	detailHeader.Wrapping = fyne.TextWrapWord

	detailEntry := widget.NewMultiLineEntry()
	detailEntry.Wrapping = fyne.TextWrapWord

	var currentItem *certInspectorItem
	jumpASN1Btn := widget.NewButtonWithIcon("🌳 在 ASN.1 语法树中定位", theme.ZoomInIcon(), func() {
		if currentItem != nil && currentItem.oid != "" && onJumpToASN1 != nil {
			onJumpToASN1(currentItem.oid)
		}
	})
	jumpASN1Btn.Hide()

	copyRawBtn := widget.NewButtonWithIcon("复制原始Hex", theme.ContentCopyIcon(), func() {
		if currentItem != nil && currentItem.rawHex != "" {
			fyne.CurrentApp().Driver().AllWindows()[0].Clipboard().SetContent(currentItem.rawHex)
		}
	})
	copyTextBtn := widget.NewButtonWithIcon("复制详情文本", theme.ContentCopyIcon(), func() {
		if detailEntry.Text != "" {
			fyne.CurrentApp().Driver().AllWindows()[0].Clipboard().SetContent(detailEntry.Text)
		}
	})

	showItem := func(it certInspectorItem) {
		cp := it
		currentItem = &cp
		if it.oid != "" {
			detailHeader.SetText(fmt.Sprintf("%s  (%s)", it.title, it.oid))
			jumpASN1Btn.Show()
		} else {
			detailHeader.SetText(it.title)
			jumpASN1Btn.Hide()
		}
		if it.rawHex != "" {
			copyRawBtn.Show()
		} else {
			copyRawBtn.Hide()
		}

		text := truncateLargeDisplayText(it.fullText, 6000)
		detailEntry.OnChanged = nil
		detailEntry.SetText(text)
		expected := text
		detailEntry.OnChanged = func(s string) {
			if s == expected {
				return
			}
			detailEntry.SetText(expected)
		}
	}

	// 计算左侧列表所有字段名与摘要的实际最大像素宽度，以便 HScroll 支持完整左右横向滚动
	textSize := theme.TextSize()
	maxTitleWidth := float32(190)
	maxValWidth := float32(220)
	for _, it := range allItems {
		tw := fyne.MeasureText(it.title, textSize, fyne.TextStyle{Bold: true}).Width + 24
		if tw > maxTitleWidth {
			maxTitleWidth = tw
		}
		shortSample := it.shortValue
		if len(shortSample) > 300 {
			shortSample = shortSample[:300]
		}
		vw := fyne.MeasureText(shortSample, textSize, fyne.TextStyle{}).Width + 36
		if vw > maxValWidth {
			maxValWidth = vw
		}
	}
	if maxValWidth > 2400 {
		maxValWidth = 2400
	}
	totalRowWidth := maxTitleWidth + maxValWidth + 24

	list := widget.NewList(
		func() int { return len(filtered) },
		func() fyne.CanvasObject {
			nameLbl := widget.NewLabel("Field")
			nameLbl.TextStyle = fyne.TextStyle{Bold: true}
			nameLbl.Truncation = fyne.TextTruncateOff
			nameLbl.Wrapping = fyne.TextWrapOff
			valLbl := widget.NewLabel("Summary")
			valLbl.Truncation = fyne.TextTruncateOff
			valLbl.Wrapping = fyne.TextWrapOff
			return container.NewBorder(nil, nil, container.NewGridWrap(fyne.NewSize(maxTitleWidth, 28), nameLbl), nil, valLbl)
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id < 0 || id >= len(filtered) {
				return
			}
			it := filtered[id]
			border := obj.(*fyne.Container)
			nameWrap := border.Objects[1].(*fyne.Container)
			nameLbl := nameWrap.Objects[0].(*widget.Label)
			valLbl := border.Objects[0].(*widget.Label)
			nameLbl.SetText(it.title)
			valLbl.SetText(it.shortValue)
		},
	)

	list.OnSelected = func(id widget.ListItemID) {
		if id >= 0 && id < len(filtered) {
			showItem(filtered[id])
		}
	}

	// 顶部筛选 + 搜索栏
	filterMode := "全部"
	searchBox := widget.NewEntry()
	searchBox.SetPlaceHolder("🔍 搜索字段 / OID / 内容...")

	applyListFilter := func() {
		q := strings.TrimSpace(strings.ToLower(searchBox.Text))
		filtered = filtered[:0]
		for _, it := range allItems {
			switch filterMode {
			case "仅扩展项":
				if !it.isExtension {
					continue
				}
			case "关键扩展":
				if !it.isExtension || !it.isCritical {
					continue
				}
			}
			if q != "" {
				blob := strings.ToLower(it.title + " " + it.shortValue + " " + it.oid + " " + it.fullText)
				if !strings.Contains(blob, q) {
					continue
				}
			}
			filtered = append(filtered, it)
		}
		list.Refresh()
		if len(filtered) > 0 {
			list.Select(0)
		}
	}

	filterSelect := widget.NewSelect([]string{"全部", "仅扩展项", "关键扩展"}, func(sel string) {
		filterMode = sel
		applyListFilter()
	})
	filterSelect.Selected = "全部"
	searchBox.OnChanged = func(string) { applyListFilter() }

	leftTopBar := container.NewBorder(nil, nil, filterSelect, nil, searchBox)
	horizScrollableList := container.NewHScroll(
		container.New(flexibleSplitPaneLayout{minWidth: totalRowWidth, minHeight: 120}, list),
	)
	leftPanel := container.NewBorder(container.NewVBox(leftTopBar, widget.NewSeparator()), nil, nil, nil, horizScrollableList)

	rightBottomBar := container.NewVBox(
		widget.NewSeparator(),
		container.NewAdaptiveGrid(3, jumpASN1Btn, copyTextBtn, copyRawBtn),
	)
	rightPanel := container.NewBorder(
		container.NewVBox(detailHeader, widget.NewSeparator()),
		rightBottomBar,
		nil, nil,
		detailEntry,
	)

	split := container.NewHSplit(
		wrapFlexibleSplitPane(leftPanel, 160),
		wrapFlexibleSplitPane(rightPanel, 160),
	)
	split.SetOffset(0.45)

	if len(filtered) > 0 {
		list.Select(0)
	}
	return split
}

// buildParsedCertificateDetail 构建支持抗量子算法与完整密钥信息的证书详情映射
func buildParsedCertificateDetail(cert *helper.ParsedCertificate) (keys []string, certDetail map[string]string, fullRawMap map[string]string) {
	certDetail = make(map[string]string)
	fullRawMap = make(map[string]string)

	keys = []string{
		"Version",
		"SerialNumber",
		"SubjectName",
		"IssueName",
		"NotBefore",
		"NotAfter",
		"SignatureAlgorithm",
		"PublicKeyAlgorithm",
		"PublicKeySummary",
		"PublicKeyDetail",
		"PublicKey",
		"Signature",
		"SHA256Fingerprint",
	}

	certDetail["Version"] = fmt.Sprintf("v%d", cert.Version)
	certDetail["SerialNumber"] = cert.SerialNumberHex
	certDetail["SubjectName"] = cert.Subject
	certDetail["IssueName"] = cert.Issuer
	certDetail["NotBefore"] = util.ToBeijingTime(cert.NotBefore).Format(util.DateTime) + " (CST)"
	certDetail["NotAfter"] = util.ToBeijingTime(cert.NotAfter).Format(util.DateTime) + " (CST)"
	certDetail["SignatureAlgorithm"] = cert.SignatureAlgorithm.Display
	certDetail["PublicKeyAlgorithm"] = cert.PublicKeyAlgorithm.Display
	certDetail["PublicKeySummary"] = cert.PublicKey.Summary

	pubDetailText := cert.PublicKey.ExtraDetail
	fullRawMap["PublicKeyDetail"] = hex.EncodeToString(cert.PublicKey.KeyBytes)
	certDetail["PublicKeyDetail"] = truncateLargeDisplayText(pubDetailText, 8000)

	spkiB64 := base64.StdEncoding.EncodeToString(cert.PublicKey.RawSPKI)
	fullRawMap["PublicKey"] = spkiB64
	certDetail["PublicKey"] = spkiB64

	sigFullHex := hex.EncodeToString(cert.SignatureBytes)
	fullRawMap["Signature"] = sigFullHex
	sigFormatted := fmt.Sprintf("签名字节数: %d 字节\n%s", len(cert.SignatureBytes), helper.FormatHexBlock(cert.SignatureBytes, false))
	certDetail["Signature"] = truncateLargeDisplayText(sigFormatted, 8000)

	certDetail["SHA256Fingerprint"] = cert.SHA256Fingerprint

	if len(cert.Diagnostics) > 0 {
		keys = append(keys, "Diagnostics")
		certDetail["Diagnostics"] = strings.Join(cert.Diagnostics, "\n")
	}

	return keys, certDetail, fullRawMap
}

func truncateLargeDisplayText(s string, maxChars int) string {
	if len(s) <= maxChars {
		return s
	}
	return s[:maxChars] + fmt.Sprintf("\n... (内容较长已折叠，总长 %d 字符，点击下方「复制原始Hex」可复制完整数据)", len(s))
}

// buildParsedCertificateExtensions 构建结构化中文扩展展示映射（保持出现顺序并支持重复 OID）
func buildParsedCertificateExtensions(cert *helper.ParsedCertificate) (keys []string, certExtensions map[string]string) {
	certExtensions = make(map[string]string)
	keys = make([]string, 0, len(cert.ExtensionDetails))
	usedLabels := make(map[string]int)

	for _, ext := range cert.ExtensionDetails {
		var label string
		if ext.Status == helper.ExtensionRawOnly && ext.ChineseName == "未知扩展" {
			label = fmt.Sprintf("未知扩展 (%s)", ext.OID)
		} else {
			label = fmt.Sprintf("%s / %s (%s)", ext.ChineseName, ext.EnglishName, ext.OID)
		}
		usedLabels[label]++
		if usedLabels[label] > 1 {
			label = fmt.Sprintf("%s #%d", label, usedLabels[label])
		}

		keys = append(keys, label)

		var valBuilder strings.Builder
		if ext.Critical {
			valBuilder.WriteString("[Critical / 关键扩展] ")
		}
		valBuilder.WriteString("摘要: " + ext.Summary)
		if ext.FormattedText != "" && ext.FormattedText != ext.Summary {
			maxExtChars := 8000
			if ext.OID == "1.2.156.112562.2.3.2.4" || ext.OID == "2.16.840.1.114027.80.6.1" {
				maxExtChars = 40000
			}
			valBuilder.WriteString("\n" + truncateLargeDisplayText(ext.FormattedText, maxExtChars))
		}
		certExtensions[label] = valBuilder.String()
	}

	return keys, certExtensions
}

func buildCertificateDetail(certificate *Certificate) (keys []string, certDetail map[string]string) {
	if certificate != nil && len(certificate.Raw) > 0 {
		if parsed, err := helper.ParseCertificateDetailed(certificate.Raw); err == nil {
			k, d, _ := buildParsedCertificateDetail(parsed)
			return k, d
		}
	}

	certDetail = make(map[string]string)
	keys = []string{"SerialNumber", "SubjectName", "IssueName", "NotBefore", "NotAfter", "PublicKey", "PublicKeyAlgorithm", "SignatureAlgorithm"}
	certDetail[keys[0]] = hex.EncodeToString(certificate.SerialNumber.Bytes())
	certDetail[keys[1]] = certificate.Subject.String()
	certDetail[keys[2]] = certificate.Issuer.String()
	certDetail[keys[3]] = util.ToBeijingTime(certificate.NotBefore).String()
	certDetail[keys[4]] = util.ToBeijingTime(certificate.NotAfter).String()
	certDetail[keys[5]] = base64.StdEncoding.EncodeToString(certificate.RawSubjectPublicKeyInfo)
	certDetail[keys[6]] = ParsePublicKeyAlg(certificate.PublicKeyAlgorithm)
	certDetail[keys[7]] = certificate.SignatureAlgorithm.String()

	return keys, certDetail
}

// 解析证书扩展项（兼容旧签名，内部委托统一扩展解码器）
func buildCertificateExtensions(certificate *Certificate) (keys []string, certExtensions map[string]string) {
	if certificate != nil && len(certificate.Raw) > 0 {
		if parsed, err := helper.ParseCertificateDetailed(certificate.Raw); err == nil {
			return buildParsedCertificateExtensions(parsed)
		}
	}
	details := helper.DecodeCertificateExtensions(certificate.Extensions)
	dummy := &helper.ParsedCertificate{ExtensionDetails: details}
	return buildParsedCertificateExtensions(dummy)
}

// 解析证书策略扩展项
func parseCertificatePolicies(data []byte) string {
	var result string
	// 尝试解析证书策略中的CPS URL
	//result := fmt.Sprintf("Certificate Policies (Length: %d bytes)\n", len(data))
	//
	//// 显示原始十六进制值
	//hexValue := hex.EncodeToString(data)
	//result += fmt.Sprintf("Raw Hex: %s\n\n", formatHexDisplay(hexValue))

	// 尝试解析ASN.1结构以提取CPS URL
	cpsUrls := extractCPSUrls(data)
	if len(cpsUrls) > 0 {
		result += "CPS (Certificate Practice Statement) URLs:\n"
		for i, url := range cpsUrls {
			result += fmt.Sprintf("  %d. %s\n", i+1, url)
		}
		result += "\n"
	} else {
		result += "未找到CPS URLs或解析失败\n\n"
	}

	// 添加解析说明
	result += "解析说明:\n"
	result += "证书策略扩展包含以下信息:\n"
	result += "1. 策略标识符(Policy Identifiers) - OID格式\n"
	result += "2. 可选的策略限定符(Policy Qualifiers) - 包括CPS指针和用户声明\n"

	// 添加常见证书策略OID的说明
	result += "\n常见证书策略OID:\n"
	result += "- 1.3.6.1.5.5.7.2.1: CPS (Certificate Practice Statement)\n"
	result += "- 1.3.6.1.5.5.7.2.2: User Notice\n"

	// 如果数据较大，提醒用户使用专业工具进行完整解析
	if len(data) > 200 {
		result += "\n注意: 对于复杂的证书策略结构，建议使用专业ASN.1解析工具进行完整解析"
	}

	return result
}

// 格式化十六进制显示
func formatHexDisplay(hexStr string) string {
	var result string
	for i := 0; i < len(hexStr); i += 32 {
		end := i + 32
		if end > len(hexStr) {
			end = len(hexStr)
		}
		result += hexStr[i:end] + "\n"
	}
	return result
}

// 从证书策略数据中提取CPS URLs
func extractCPSUrls(data []byte) []string {
	var urls []string

	// 将字节数据转换为十六进制字符串
	hexData := hex.EncodeToString(data)

	// 查找http://或https://模式
	httpPattern := "687474703a2f2f"    // "http://"
	httpsPattern := "68747470733a2f2f" // "https://"

	// 查找所有可能的URL
	urls = append(urls, findUrlsInHex(hexData, httpPattern)...)
	urls = append(urls, findUrlsInHex(hexData, httpsPattern)...)

	// 去重
	uniqueUrls := []string{}
	seen := make(map[string]bool)
	for _, url := range urls {
		if !seen[url] {
			seen[url] = true
			uniqueUrls = append(uniqueUrls, url)
		}
	}

	return uniqueUrls
}

// 在十六进制数据中查找URL
func findUrlsInHex(hexData, pattern string) []string {
	var urls []string

	// 查找所有匹配的模式
	start := 0
	for {
		idx := strings.Index(hexData[start:], pattern)
		if idx == -1 {
			break
		}

		// 计算实际索引位置
		actualIdx := start + idx

		// 提取URL
		url := extractURLFromHex(hexData, actualIdx)
		if url != "" {
			urls = append(urls, url)
		}

		// 移动起始位置
		start = actualIdx + len(pattern)
	}

	return urls
}

// 从十六进制数据中提取URL
func extractURLFromHex(hexData string, startIndex int) string {
	// 从指定位置开始，尝试提取URL直到遇到结束字符
	// 这是一个简化的实现，实际应用中可能需要更复杂的ASN.1解析

	// 查找URL的结束位置
	endIndex := len(hexData)

	// 查找可能的结束标记
	// 在ASN.1中，URL通常以0x00或下一个结构标记结束
	for i := startIndex; i < len(hexData)-2; i += 2 {
		// 检查是否是结束标记
		if i+2 <= len(hexData) {
			nextBytes := hexData[i : i+2]
			// 00可能是字符串结束标记
			// 13是IA5String的标记
			// 0c是UTF8String的标记
			if nextBytes == "00" || nextBytes == "13" || nextBytes == "0c" {
				endIndex = i
				break
			}
		}
	}

	// 提取URL部分的十六进制数据
	urlHex := hexData[startIndex:endIndex]

	// 将十六进制转换为字节，再转换为字符串
	bytes, err := hex.DecodeString(urlHex)
	if err != nil {
		return ""
	}

	// 检查是否是有效的URL字符
	urlStr := string(bytes)
	if strings.HasPrefix(urlStr, "http://") || strings.HasPrefix(urlStr, "https://") {
		// 验证URL格式，确保包含域名
		if strings.Contains(urlStr, ".") && len(urlStr) > 10 {
			// 简单清理URL，移除可能的尾随字符
			// 查找URL的结束位置
			endChars := []string{"\x00", "\x13", "\x0c", "\n", "\r"}
			for _, endChar := range endChars {
				if idx := strings.Index(urlStr, endChar); idx != -1 {
					urlStr = urlStr[:idx]
				}
			}
			return urlStr
		}
	}

	return ""
}

// 解析主题密钥标识符扩展项
func parseSubjectKeyIdentifier(data []byte) string {
	return hex.EncodeToString(data)
}

// 解析颁发机构密钥标识符扩展项
func parseAuthorityKeyIdentifier(data []byte) string {
	// 简化的解析，实际结构可能更复杂
	return hex.EncodeToString(data)
}

// 解析基本约束扩展项
func parseBasicConstraints(data []byte) string {
	// 简化的解析
	hexValue := hex.EncodeToString(data)
	if len(hexValue) > 1000 {
		hexValue = hexValue[:1000] + "...(已截断)"
	}
	return "Basic Constraints (Hex): " + hexValue
}

// 解析密钥用法扩展项
func parseKeyUsage(data []byte) string {
	// 尝试解析密钥用法的ASN.1结构
	//result := fmt.Sprintf("Key Usage (Length: %d bytes)\n", len(data))
	//
	//// 显示原始十六进制值
	//hexValue := hex.EncodeToString(data)
	//result += fmt.Sprintf("Raw Hex: %s\n\n", formatHexDisplay(hexValue))
	var result string
	// 尝试解析密钥用法的位图
	keyUsage := parseKeyUsageBitmap(data)
	if keyUsage != "" {
		result += "解析结果:\n"
		result += keyUsage
	} else {
		result += "解析失败，显示原始十六进制值\n"
	}

	// 添加常见密钥用法说明
	result += "\n常见密钥用法位定义:\n"
	result += "  bit 0: Digital Signature (数字签名)\n"
	result += "  bit 1: Non Repudiation (不可否认)\n"
	result += "  bit 2: Key Encipherment (密钥加密)\n"
	result += "  bit 3: Data Encipherment (数据加密)\n"
	result += "  bit 4: Key Agreement (密钥协商)\n"
	result += "  bit 5: Cert Sign (证书签发)\n"
	result += "  bit 6: CRL Sign (CRL签发)\n"
	result += "  bit 7: Encipher Only (仅加密)\n"
	result += "  bit 8: Decipher Only (仅解密)\n"

	return result
}

// 解析密钥用法位图
func parseKeyUsageBitmap(data []byte) string {
	// 提取位图数据
	var keyUsageBytes []byte

	// 如果数据以BIT STRING标记开始 (0x03)
	if len(data) >= 3 && data[0] == 0x03 {
		length := int(data[1])
		if length > 0 && 2+length <= len(data) {
			// unusedBits := data[2]  // 未使用位数
			if length > 1 {
				keyUsageBytes = data[3 : 2+length]
			}
		}
	} else {
		// 假设数据本身就是位图
		keyUsageBytes = data
	}

	if len(keyUsageBytes) == 0 {
		return ""
	}

	// 解析位图
	var usageStrings []string

	// 定义密钥用法位的含义
	usageMap := map[int]string{
		0: "Digital Signature (数字签名)",
		1: "Non Repudiation (不可否认)",
		2: "Key Encipherment (密钥加密)",
		3: "Data Encipherment (数据加密)",
		4: "Key Agreement (密钥协商)",
		5: "Cert Sign (证书签发)",
		6: "CRL Sign (CRL签发)",
		7: "Encipher Only (仅加密)",
		8: "Decipher Only (仅解密)",
	}

	// 解析每个字节的位 (从最高位到最低位)
	for i, b := range keyUsageBytes {
		for j := 7; j >= 0; j-- { // 从bit 7到bit 0
			// 检查位是否设置
			if b&(1<<uint(j)) != 0 {
				bitPos := i*8 + (7 - j) // 转换为从0开始的位置
				if usage, exists := usageMap[bitPos]; exists {
					usageStrings = append(usageStrings, usage)
				} else {
					usageStrings = append(usageStrings, fmt.Sprintf("Unknown Usage (Bit %d)", bitPos))
				}
			}
		}
	}

	if len(usageStrings) > 0 {
		result := ""
		for _, usage := range usageStrings {
			result += "  - " + usage + "\n"
		}
		return result
	}

	return ""
}

// 解析CRL分发点扩展项
func parseCRLDistributionPoints(data []byte) string {
	//result := fmt.Sprintf("CRL Distribution Points (Length: %d bytes)\n", len(data))
	//
	//// 显示原始十六进制值
	//hexValue := hex.EncodeToString(data)
	//result += fmt.Sprintf("Raw Hex: %s\n\n", formatHexDisplay(hexValue))
	var result string
	// 尝试解析ASN.1结构以提取CRL URL
	crlUrls := extractCRLUrls(data)
	if len(crlUrls) > 0 {
		result += "CRL Distribution URLs:\n"
		for i, url := range crlUrls {
			result += fmt.Sprintf("  %d. %s\n", i+1, url)
		}
		result += "\n"
	} else {
		result += "未找到CRL URLs或解析失败\n\n"
	}

	// 添加解析说明
	result += "解析说明:\n"
	result += "CRL分发点扩展包含以下信息:\n"
	result += "1. CRL分发点URL - 用于下载证书吊销列表\n"
	result += "2. 可能包含多个分发点以提供冗余\n"

	return result
}

// 从CRL分发点数据中提取URLs
func extractCRLUrls(data []byte) []string {
	var urls []string

	// 将字节数据转换为十六进制字符串
	hexData := hex.EncodeToString(data)

	// 查找http://或https://模式
	httpPattern := "687474703a2f2f"    // "http://"
	httpsPattern := "68747470733a2f2f" // "https://"

	// 查找所有可能的URL
	urls = append(urls, findUrlsInHex(hexData, httpPattern)...)
	urls = append(urls, findUrlsInHex(hexData, httpsPattern)...)

	// 去重
	uniqueUrls := []string{}
	seen := make(map[string]bool)
	for _, url := range urls {
		if !seen[url] {
			seen[url] = true
			uniqueUrls = append(uniqueUrls, url)
		}
	}

	return uniqueUrls
}

// 解析扩展密钥用法扩展项
func parseExtendedKeyUsage(data []byte) string {
	// 简化的解析
	hexValue := hex.EncodeToString(data)
	if len(hexValue) > 1000 {
		hexValue = hexValue[:1000] + "...(已截断)"
	}
	return "Extended Key Usage (Hex): " + hexValue
}

// 解析Authority Information Access扩展项
func parseAuthorityInformationAccess(data []byte) string {
	result := fmt.Sprintf("Authority Information Access (Length: %d bytes)\n", len(data))

	// 显示原始十六进制值
	hexValue := hex.EncodeToString(data)
	result += fmt.Sprintf("Raw Hex: %s\n\n", formatHexDisplay(hexValue))

	// 使用重新设计的解析器
	parser := NewAuthorityInfoAccessParser(data)
	accessInfos := parser.Parse()

	if len(accessInfos) > 0 {
		result += "Authority Access Information:\n"
		for i, info := range accessInfos {
			result += fmt.Sprintf("  %d. Method: %s\n", i+1, info.Method)
			result += fmt.Sprintf("     Location: %s\n", info.Location)
		}
		result += "\n"
	} else {
		result += "未找到访问信息或解析失败\n\n"
	}

	// 添加解析说明
	result += "解析说明:\n"
	result += "Authority Information Access扩展包含以下信息:\n"
	result += "1. 访问方法 - 如OCSP、CA Issuers等\n"
	result += "2. 访问位置 - 对应的URL地址\n"
	result += "3. 可能包含多个访问信息条目\n\n"

	// 添加常见访问方法OID的说明
	result += "常见访问方法OID:\n"
	result += "- 1.3.6.1.5.5.7.48.1: OCSP (在线证书状态协议)\n"
	result += "- 1.3.6.1.5.5.7.48.2: CA Issuers (CA证书颁发者)\n"

	return result
}

// ParseAuthorityInformationAccessForTest 是parseAuthorityInformationAccess的导出版本，用于测试
func ParseAuthorityInformationAccessForTest(data []byte) string {
	return parseAuthorityInformationAccess(data)
}

// NewAuthorityInfoAccessParserForTest 是NewAuthorityInfoAccessParser的导出版本，用于测试
func NewAuthorityInfoAccessParserForTest(data []byte) *AuthorityInfoAccessParser {
	return NewAuthorityInfoAccessParser(data)
}

// AuthorityInfoAccessParser 用于解析Authority Information Access扩展
type AuthorityInfoAccessParser struct {
	data    []byte
	hexData string
}

// AuthorityAccessInfo 存储访问信息
type AuthorityAccessInfo struct {
	Method   string
	Location string
}

// NewAuthorityInfoAccessParser 创建新的解析器实例
func NewAuthorityInfoAccessParser(data []byte) *AuthorityInfoAccessParser {
	return &AuthorityInfoAccessParser{
		data:    data,
		hexData: hex.EncodeToString(data),
	}
}

// Parse 解析Authority Information Access扩展
func (p *AuthorityInfoAccessParser) Parse() []AuthorityAccessInfo {
	var accessInfos []AuthorityAccessInfo

	// 定义已知的访问方法OID
	accessMethods := map[string]string{
		"2b06010505073001": "OCSP",
		"2b06010505073002": "CA Issuers",
		"2b06010505073003": "Time Stamping",
		"2b06010505073004": "CA Repository",
	}

	// 首先尝试使用ASN.1解析
	accessInfos = p.parseWithASN1()

	// 添加标志变量，记录ASN.1是否解析成功
	asn1Parsed := len(accessInfos) > 0

	// 只有当ASN.1解析失败或没有找到信息时，才使用回退方法
	// 这样可以避免解析结果被覆盖的问题
	if !asn1Parsed {
		accessInfos = p.fallbackParsing(accessMethods)
	}

	// 去重
	return p.deduplicate(accessInfos)
}

// parseWithASN1 使用ASN.1结构解析Authority Information Access扩展
func (p *AuthorityInfoAccessParser) parseWithASN1() []AuthorityAccessInfo {
	var accessInfos []AuthorityAccessInfo

	// 确保数据不为空
	if len(p.data) == 0 {
		return accessInfos
	}

	// 查找SEQUENCE标记 (0x30) - AuthorityInfoAccessSyntax是SEQUENCE OF AccessDescription
	if len(p.data) < 2 || p.data[0] != 0x30 {
		return accessInfos
	}

	// 解析外层SEQUENCE长度
	seqLen, lenBytes := p.parseLength(1)
	// 改进长度检查逻辑：如果声明的长度超过实际数据长度，则使用实际数据长度
	actualDataLen := len(p.data) - 1 - lenBytes
	if seqLen <= 0 {
		return accessInfos
	} else if seqLen > actualDataLen {
		// 如果声明的长度大于实际可用数据，使用实际数据长度
		seqLen = actualDataLen
	}

	// 解析SEQUENCE中的AccessDescription条目
	pos := 1 + lenBytes
	endPos := 1 + lenBytes + seqLen

	// 添加安全检查，防止无限循环
	maxIterations := 100
	iterations := 0

	for pos < endPos && pos < len(p.data) && iterations < maxIterations {
		// 解析单个AccessDescription
		accessInfo := p.parseSingleAccessDescription(pos, endPos)
		if accessInfo.Method != "" && accessInfo.Location != "" {
			accessInfos = append(accessInfos, accessInfo)
		}

		// 移动到下一个AccessDescription
		// 需要解析当前AccessDescription的长度
		_, descTotalLen := p.parseAccessDescriptionLength(pos)
		if descTotalLen <= 0 {
			// 如果当前AccessDescription解析失败，尝试手动查找下一个
			for i := pos + 1; i < len(p.data) && i < endPos; i++ {
				if p.data[i] == 0x30 { // 找到下一个SEQUENCE标记
					pos = i
					break
				}
			}
			// 如果没找到下一个SEQUENCE标记，跳出循环
			if pos <= 1+lenBytes+seqLen {
				break
			}
		} else {
			// 确保不会超出边界
			if pos+descTotalLen > len(p.data) {
				break
			}
			pos += descTotalLen
		}
		iterations++
	}

	return accessInfos
}

// parseAccessDescriptionLength 解析单个AccessDescription的总长度
func (p *AuthorityInfoAccessParser) parseAccessDescriptionLength(startPos int) (contentLen int, totalLen int) {
	// 边界检查
	if startPos >= len(p.data) || startPos < 0 {
		return -1, -1
	}

	// AccessDescription是一个SEQUENCE
	if p.data[startPos] != 0x30 {
		return -1, -1
	}

	// 解析SEQUENCE长度
	seqLen, lenBytes := p.parseLength(startPos + 1)
	if seqLen <= 0 {
		return -1, -1
	}

	// 防止整数溢出
	if seqLen > 10000 || lenBytes > 10 {
		return -1, -1
	}

	totalLen = 1 + lenBytes + seqLen
	return seqLen, totalLen
}

// parseSingleAccessDescription 解析单个AccessDescription
func (p *AuthorityInfoAccessParser) parseSingleAccessDescription(startPos int, endPos int) AuthorityAccessInfo {
	// 确保有足够的数据
	// 修正边界检查条件，只需要确保有足够的数据来解析基本结构
	if startPos >= len(p.data) || startPos >= endPos || startPos < 0 || endPos > len(p.data) {
		return AuthorityAccessInfo{}
	}

	// AccessDescription是一个SEQUENCE
	if p.data[startPos] != 0x30 {
		return AuthorityAccessInfo{}
	}

	// 解析SEQUENCE长度
	seqLen, lenBytes := p.parseLength(startPos + 1)
	if seqLen <= 0 || startPos+1+lenBytes+seqLen > len(p.data) || startPos+1+lenBytes+seqLen > endPos {
		return AuthorityAccessInfo{}
	}

	// 解析AccessDescription内容
	contentStart := startPos + 1 + lenBytes
	contentEnd := contentStart + seqLen

	if contentStart >= contentEnd || contentEnd > len(p.data) || contentStart < 0 {
		return AuthorityAccessInfo{}
	}

	// 解析accessMethod (OID)
	oidPos := contentStart
	if oidPos >= len(p.data) || p.data[oidPos] != 0x06 { // OID标记
		return AuthorityAccessInfo{}
	}

	oidLen, oidLenBytes := p.parseLength(oidPos + 1)
	if oidLen <= 0 || oidPos+1+oidLenBytes+oidLen > len(p.data) || oidPos+1+oidLenBytes+oidLen > contentEnd {
		return AuthorityAccessInfo{}
	}

	// 确保OID长度合理
	if oidLen > 100 || oidLen <= 0 {
		return AuthorityAccessInfo{}
	}

	// 边界检查
	if oidPos+1+oidLenBytes+oidLen > len(p.data) {
		return AuthorityAccessInfo{}
	}

	oidBytes := p.data[oidPos+1+oidLenBytes : oidPos+1+oidLenBytes+oidLen]
	oidHex := hex.EncodeToString(oidBytes)

	// 将OID转换为方法名称
	method := p.oidToMethodName(oidHex)

	// 解析accessLocation (GeneralName)
	locationPos := oidPos + 1 + oidLenBytes + oidLen
	if locationPos >= len(p.data) || locationPos >= contentEnd {
		return AuthorityAccessInfo{}
	}

	// 查找URI标记 (context-specific tag 6 - 0x86)
	if p.data[locationPos] == 0x86 {
		// 解析URI长度
		uriLen, uriLenBytes := p.parseLength(locationPos + 1)
		if uriLen > 0 && uriLen < 1000 && locationPos+1+uriLenBytes+uriLen <= len(p.data) && locationPos+1+uriLenBytes+uriLen <= contentEnd {
			// 提取URI数据
			uriStart := locationPos + 1 + uriLenBytes
			uriEnd := locationPos + 1 + uriLenBytes + uriLen

			// 边界检查
			if uriStart >= len(p.data) || uriEnd > len(p.data) || uriStart >= uriEnd {
				return AuthorityAccessInfo{}
			}

			uriBytes := p.data[uriStart:uriEnd]
			uriStr := string(uriBytes)

			// 验证URI格式
			if (strings.HasPrefix(uriStr, "http://") || strings.HasPrefix(uriStr, "https://")) &&
				len(uriStr) > 10 && len(uriStr) < 500 {
				// 清理URL末尾可能的控制字符
				cleanURL := p.cleanURL(uriStr)
				// 即使清理后的URL为空，也返回原始URL
				if cleanURL == "" {
					cleanURL = uriStr
				}
				return AuthorityAccessInfo{
					Method:   method,
					Location: cleanURL,
				}
			}
		}
	}

	return AuthorityAccessInfo{}
}

// cleanURL 清理URL末尾可能的无效字符
func (p *AuthorityInfoAccessParser) cleanURL(url string) string {
	// 移除URL末尾的控制字符和无效字符
	for len(url) > 0 {
		lastChar := url[len(url)-1]
		// 如果是控制字符或非打印字符，则移除
		if lastChar < 32 || (lastChar >= 127 && lastChar <= 159) || lastChar == 0x00 {
			url = url[:len(url)-1]
		} else {
			break
		}
	}

	// 确保URL以有效的字符结尾
	for len(url) > 0 {
		lastChar := url[len(url)-1]
		if lastChar == '.' || lastChar == '/' {
			url = url[:len(url)-1]
		} else {
			break
		}
	}

	// 查找URL中第一个有效的结束位置（http://或https://之后的第一个控制字符或结构标记）
	if strings.Contains(url, "http://") {
		httpIdx := strings.Index(url, "http://")
		if httpIdx >= 0 {
			// 从http://之后开始查找结束位置
			startSearch := httpIdx + 7 // "http://".length
			for i := startSearch; i < len(url); i++ {
				char := url[i]
				// 如果遇到控制字符或特殊标记，截断URL
				if char < 32 || (char >= 127 && char <= 159) || char == 0x00 {
					url = url[:i]
					break
				}
			}
		}
	} else if strings.Contains(url, "https://") {
		httpsIdx := strings.Index(url, "https://")
		if httpsIdx >= 0 {
			// 从https://之后开始查找结束位置
			startSearch := httpsIdx + 8 // "https://".length
			for i := startSearch; i < len(url); i++ {
				char := url[i]
				// 如果遇到控制字符或特殊标记，截断URL
				if char < 32 || (char >= 127 && char <= 159) || char == 0x00 {
					url = url[:i]
					break
				}
			}
		}
	}

	return url
}

// parseLength 解析ASN.1长度字段
func (p *AuthorityInfoAccessParser) parseLength(startPos int) (length int, lenBytes int) {
	// 边界检查
	if startPos >= len(p.data) {
		return -1, 0
	}

	firstByte := p.data[startPos]
	if firstByte&0x80 == 0 { // 短格式
		return int(firstByte), 1
	} else { // 长格式
		lenBytesCount := int(firstByte & 0x7F)
		// 验证长度字节数是否合理
		if lenBytesCount > 4 || lenBytesCount <= 0 {
			return -1, 0
		}

		// 边界检查
		if startPos+1+lenBytesCount > len(p.data) {
			return -1, 0
		}

		length = 0
		for i := 0; i < lenBytesCount; i++ {
			// 防止整数溢出
			if length > 1000000 {
				return -1, 0
			}
			length = (length << 8) | int(p.data[startPos+1+i])
		}
		return length, 1 + lenBytesCount
	}
}

// oidToMethodName 将OID转换为方法名称
func (p *AuthorityInfoAccessParser) oidToMethodName(oidHex string) string {
	methodNames := map[string]string{
		"2b06010505073001": "OCSP",
		"2b06010505073002": "CA Issuers",
		"2b06010505073003": "Time Stamping",
		"2b06010505073004": "CA Repository",
	}

	if name, exists := methodNames[oidHex]; exists {
		return name
	}

	return "Unknown (" + oidHex + ")"
}

// OidToMethodNameForTest 是oidToMethodName的导出版本，用于测试
func (p *AuthorityInfoAccessParser) OidToMethodNameForTest(oidHex string) string {
	return p.oidToMethodName(oidHex)
}

// fallbackParsing 回退解析方法
func (p *AuthorityInfoAccessParser) fallbackParsing(accessMethods map[string]string) []AuthorityAccessInfo {
	var accessInfos []AuthorityAccessInfo

	// HTTP和HTTPS URL模式
	httpPattern := "687474703a2f2f"    // "http://"
	httpsPattern := "68747470733a2f2f" // "https://"

	// 查找所有OID位置
	for oid, methodName := range accessMethods {
		positions := p.findOIDPositions(oid)
		for _, pos := range positions {
			url := p.findURLForOID(pos, len(oid), httpPattern, httpsPattern)
			if url != "" {
				accessInfo := AuthorityAccessInfo{
					Method:   methodName,
					Location: url,
				}
				accessInfos = append(accessInfos, accessInfo)
			}
		}
	}

	return accessInfos
}

// findOIDPositions 查找OID在十六进制数据中的位置
func (p *AuthorityInfoAccessParser) findOIDPositions(oidHex string) []int {
	var positions []int
	start := 0
	for {
		idx := strings.Index(p.hexData[start:], oidHex)
		if idx == -1 {
			break
		}
		actualIdx := start + idx
		positions = append(positions, actualIdx)
		start = actualIdx + len(oidHex)
	}
	return positions
}

// findURLForOID 在指定OID附近查找URL
func (p *AuthorityInfoAccessParser) findURLForOID(oidPosition int, oidLength int, httpPattern, httpsPattern string) string {
	// 在OID之后查找URL
	searchStart := oidPosition + oidLength
	searchEnd := searchStart + 300 // 增加搜索范围到300字符

	if searchEnd > len(p.hexData) {
		searchEnd = len(p.hexData)
	}

	// 提取搜索范围内的数据
	searchData := p.hexData[searchStart:searchEnd]

	// 查找HTTP URL
	httpIdx := strings.Index(searchData, httpPattern)
	if httpIdx != -1 {
		// 计算URL在原始数据中的实际位置
		actualURLPos := searchStart + httpIdx
		url := p.extractURLFromHexPrecise(actualURLPos)
		if url != "" {
			return url
		}
	}

	// 查找HTTPS URL
	httpsIdx := strings.Index(searchData, httpsPattern)
	if httpsIdx != -1 {
		// 计算URL在原始数据中的实际位置
		actualURLPos := searchStart + httpsIdx
		url := p.extractURLFromHexPrecise(actualURLPos)
		if url != "" {
			return url
		}
	}

	return ""
}

// extractURLFromHexPrecise 精确地从十六进制数据中提取URL
func (p *AuthorityInfoAccessParser) extractURLFromHexPrecise(startIndex int) string {
	// 查找URL的结束位置
	endIndex := len(p.hexData)

	// 查找URL结束的明确标记
	for i := startIndex + 2; i < endIndex-4; i += 2 {
		// 检查两个字节的模式
		if i+4 <= endIndex {
			fourHex := p.hexData[i : i+4]
			// 常见的结构开始标记，表示URL可能在这里结束
			if fourHex == "0000" || // NULL标记
				fourHex == "0608" || // OID开始标记
				fourHex == "3081" || // SEQUENCE开始标记
				fourHex == "3082" || // SEQUENCE开始标记
				fourHex == "0c08" || // UTF8String开始标记
				fourHex == "1308" || // PrintableString开始标记
				fourHex == "863e" || // Context-specific tag 6
				fourHex == "863f" { // Context-specific tag 6
				endIndex = i
				break
			}
		}

		// 检查单个字节的模式
		if i+2 <= endIndex {
			twoHex := p.hexData[i : i+2]
			// 单字节结束标记
			if twoHex == "00" || // NULL标记
				twoHex == "30" || // SEQUENCE开始标记
				twoHex == "06" || // OID开始标记
				twoHex == "86" { // Context-specific tag 6
				endIndex = i
				break
			}
		}
	}

	// 确保不会越界
	if endIndex > len(p.hexData) {
		endIndex = len(p.hexData)
	}

	// 提取URL部分的十六进制数据
	urlHex := p.hexData[startIndex:endIndex]

	// 将十六进制转换为字节，再转换为字符串
	bytes, err := hex.DecodeString(urlHex)
	if err != nil {
		return ""
	}

	// 检查是否是有效的URL字符
	urlStr := string(bytes)
	if strings.HasPrefix(urlStr, "http://") || strings.HasPrefix(urlStr, "https://") {
		// 验证URL格式，确保包含域名
		if strings.Contains(urlStr, ".") && len(urlStr) > 10 {
			// 清理URL，移除可能的尾随字符
			// 查找URL中可能出现的控制字符或结构标记
			for i, char := range urlStr {
				// 如果遇到控制字符或特殊标记，截断URL
				if char < 32 || (char >= 127 && char <= 159) {
					urlStr = urlStr[:i]
					break
				}
			}
			return urlStr
		}
	}

	return ""
}

// deduplicate 对访问信息进行去重
func (p *AuthorityInfoAccessParser) deduplicate(accessInfos []AuthorityAccessInfo) []AuthorityAccessInfo {
	seen := make(map[string]bool)
	var uniqueInfos []AuthorityAccessInfo

	for _, info := range accessInfos {
		key := info.Method + ":" + info.Location
		if !seen[key] {
			seen[key] = true
			uniqueInfos = append(uniqueInfos, info)
		}
	}

	return uniqueInfos
}

// 将证书详情以表格的形式添加在最后
func showCertificateDetail(orderKeys []string, certDetail map[string]string, box *fyne.Container) {
	showCertificateDetailWithRawCopy(orderKeys, certDetail, nil, box)
}

func showCertificateDetailWithRawCopy(orderKeys []string, certDetail map[string]string, fullRawMap map[string]string, box *fyne.Container) {
	fieldDisplayLabels := map[string]string{
		"Version":            "Version (版本)",
		"SerialNumber":       "SerialNumber (序列号)",
		"SubjectName":        "Subject (主体)",
		"IssueName":          "Issuer (颁发者)",
		"NotBefore":          "NotBefore (生效时间)",
		"NotAfter":           "NotAfter (失效时间)",
		"SignatureAlgorithm": "SignatureAlg (签名算法)",
		"PublicKeyAlgorithm": "PublicKeyAlg (公钥算法)",
		"PublicKeySummary":   "PublicKeyInfo (公钥摘要)",
		"PublicKeyDetail":    "PublicKeyRaw (公钥详情)",
		"PublicKey":          "SPKI (Base64)",
		"Signature":          "Signature (签名值)",
		"SHA256Fingerprint":  "SHA-256 指纹",
		"Diagnostics":        "解析说明",
	}

	for _, orderKey := range orderKeys {
		labelText := orderKey
		if friendly, ok := fieldDisplayLabels[orderKey]; ok {
			labelText = friendly
		}
		key := widget.NewLabel(labelText)
		data := certDetail[orderKey]
		var value *widget.Entry
		if len(data) > 100 || strings.Contains(data, "\n") {
			value = widget.NewMultiLineEntry()
			value.Wrapping = fyne.TextWrapWord
			if strings.Contains(orderKey, "1.2.156.112562.2.3.2.4") || strings.Contains(orderKey, "2.16.840.1.114027.80.6.1") {
				value.SetMinRowsVisible(14)
			}
			value.Resize(fyne.NewSize(400, 110))
		} else {
			value = widget.NewEntry()
		}
		value.SetText(data)

		realKey := container.New(layout.NewGridWrapLayout(fyne.Size{190, 30}), key)

		// SerialNumber 需要添加切换大小写按钮
		if orderKey == "SerialNumber" {
			isUpper := false
			currentAllowed := data
			toggleBtn := widget.NewButton("切换大小写", func() {
				if isUpper {
					currentAllowed = strings.ToLower(currentAllowed)
					isUpper = false
				} else {
					currentAllowed = strings.ToUpper(currentAllowed)
					isUpper = true
				}
				value.SetText(currentAllowed)
			})
			value.OnChanged = func(s string) {
				if s == currentAllowed {
					return
				}
				value.SetText(currentAllowed)
			}
			valueContainer := container.NewVBox(value, container.NewHBox(toggleBtn, layout.NewSpacer()))
			line := container.New(layout.NewFormLayout(), realKey, valueContainer)
			box.Add(line)
		} else if fullRawMap != nil && fullRawMap[orderKey] != "" && (orderKey == "PublicKeyDetail" || orderKey == "Signature") {
			expectedText := data
			rawToCopy := fullRawMap[orderKey]
			value.OnChanged = func(s string) {
				if s == expectedText {
					return
				}
				value.SetText(expectedText)
			}
			copyHexBtn := widget.NewButtonWithIcon("复制原始Hex", theme.ContentCopyIcon(), func() {
				clipboard := fyne.CurrentApp().Driver().AllWindows()[0].Clipboard()
				clipboard.SetContent(rawToCopy)
			})
			valueContainer := container.NewVBox(value, container.NewHBox(copyHexBtn, layout.NewSpacer()))
			line := container.New(layout.NewFormLayout(), realKey, valueContainer)
			box.Add(line)
		} else {
			expectedText := data
			value.OnChanged = func(s string) {
				if s == expectedText {
					return
				}
				value.SetText(expectedText)
			}
			realValue := container.NewStack(value)
			line := container.New(layout.NewFormLayout(), realKey, realValue)
			box.Add(line)
		}
	}
	box.Refresh()
}

func ParsePublicKeyAlg(alg PublicKeyAlgorithm) string {
	switch alg {
	case RSA:
		return "RSA"
	case DSA:
		return "DSA"
	case SM2:
		return "SM2"
	case ECDSA:
		return "ECDSA"
	default:
		return "Unknown"
	}
}

// 展示证书扩展项
func showCertificateExtensions(orderKeys []string, certExtensions map[string]string, box *fyne.Container) {
	// 添加一个分隔线和标题
	box.Add(widget.NewSeparator())
	extensionTitle := widget.NewLabel("Certificate Extensions (证书扩展项):")
	extensionTitle.TextStyle = fyne.TextStyle{Bold: true}
	box.Add(extensionTitle)

	for _, orderKey := range orderKeys {
		key := widget.NewLabel(orderKey)
		key.Wrapping = fyne.TextWrapWord
		data := certExtensions[orderKey]
		var value *widget.Entry
		if len(data) > 100 || strings.Contains(data, "\n") {
			value = widget.NewMultiLineEntry()
			value.Wrapping = fyne.TextWrapWord
			if strings.Contains(orderKey, "1.2.156.112562.2.3.2.4") || strings.Contains(orderKey, "2.16.840.1.114027.80.6.1") {
				value.SetMinRowsVisible(14)
			}
			value.Resize(fyne.NewSize(400, 110))
		} else {
			value = widget.NewEntry()
		}
		value.SetText(data)
		expectedText := data
		value.OnChanged = func(s string) {
			if s == expectedText {
				return
			}
			value.SetText(expectedText)
		}
		realKey := container.New(layout.NewGridWrapLayout(fyne.Size{220, 44}), key)
		realValue := container.NewStack(value)
		line := container.New(layout.NewFormLayout(), realKey, realValue)
		box.Add(line)
	}
	box.Refresh()
}

func buildInputCertEntry(data string) *widget.Entry {
	inputCert := widget.NewMultiLineEntry()
	inputCert.Wrapping = fyne.TextWrapWord
	inputCert.SetPlaceHolder(data)
	return inputCert
}

func buildButton(data string, icon fyne.Resource, fun func()) *widget.Button {
	if icon == nil {
		icon = theme.ConfirmIcon()
	}
	button := widget.NewButtonWithIcon(data, icon, fun)
	return button
}

// parsePEMCertificate 解析PEM格式证书
func parsePEMCertificate(pemData string) ([]byte, error) {
	// 清理输入数据，移除多余的空格和换行
	pemData = strings.TrimSpace(pemData)

	// 解析PEM块（可能包含多个块）
	var certificateData []byte
	var hasCertificate bool

	rest := []byte(pemData)
	for len(rest) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil {
			if !hasCertificate {
				return nil, fmt.Errorf("无法解析PEM数据，请检查格式是否正确")
			}
			break
		}

		// 检查PEM块类型，支持多种证书格式
		if block.Type == "CERTIFICATE" || block.Type == "X509 CERTIFICATE" || block.Type == "TRUSTED CERTIFICATE" {
			if !hasCertificate {
				// 使用第一个证书块
				certificateData = block.Bytes
				hasCertificate = true
			}
			// 如果有多个证书块，可以在这里处理证书链
			// 目前只返回第一个证书
		}

		rest = remaining
	}

	if !hasCertificate {
		return nil, fmt.Errorf("未找到有效的CERTIFICATE块，请检查PEM格式是否正确")
	}

	return certificateData, nil
}

// cleanInputData 清理输入数据，移除可能影响解析的字符
func cleanInputData(input string) string {
	// 移除所有空格、换行符、制表符等空白字符
	cleaned := strings.ReplaceAll(input, " ", "")
	cleaned = strings.ReplaceAll(cleaned, "\n", "")
	cleaned = strings.ReplaceAll(cleaned, "\r", "")
	cleaned = strings.ReplaceAll(cleaned, "\t", "")
	return strings.TrimSpace(cleaned)
}

// addBase64Padding 为Base64字符串添加填充
func addBase64Padding(s string) string {
	// Base64编码要求长度是4的倍数，添加必要的填充
	switch len(s) % 4 {
	case 2:
		return s + "=="
	case 3:
		return s + "="
	default:
		return s
	}
}

// FallbackParsingForTest 是fallbackParsing的导出版本，用于测试
func (p *AuthorityInfoAccessParser) FallbackParsingForTest(accessMethods map[string]string) []AuthorityAccessInfo {
	return p.fallbackParsing(accessMethods)
}

// ParseWithASN1ForTest 是parseWithASN1的导出版本，用于测试
func (p *AuthorityInfoAccessParser) ParseWithASN1ForTest() []AuthorityAccessInfo {
	return p.parseWithASN1()
}

// ParseLengthForTest 是parseLength的导出版本，用于测试
func (p *AuthorityInfoAccessParser) ParseLengthForTest(startPos int) (length int, lenBytes int) {
	return p.parseLength(startPos)
}

// ParseSingleAccessDescriptionForTest 是parseSingleAccessDescription的导出版本，用于测试
func (p *AuthorityInfoAccessParser) ParseSingleAccessDescriptionForTest(startPos int, endPos int) AuthorityAccessInfo {
	return p.parseSingleAccessDescription(startPos, endPos)
}

// ParseAccessDescriptionLengthForTest 是parseAccessDescriptionLength的导出版本，用于测试
func (p *AuthorityInfoAccessParser) ParseAccessDescriptionLengthForTest(startPos int) (contentLen int, totalLen int) {
	return p.parseAccessDescriptionLength(startPos)
}

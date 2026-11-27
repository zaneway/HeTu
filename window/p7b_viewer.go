package window

import (
	"HeTu/helper"
	"HeTu/util"
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

// P7bStructure 构造解析P7B证书链核心图形模块（支持PEM/Base64/Hex及抗量子算法证书链）
func P7bStructure(input *widget.Entry) *fyne.Container {
	structure := container.NewVBox()
	detail := container.NewVBox()

	// 创建状态标签和进度条
	statusLabel := widget.NewLabel("准备解析P7B证书链...")
	progressBar := widget.NewProgressBar()
	progressBar.Hide()

	//确认按钮
	confirm := widget.NewButtonWithIcon("确认", theme.ConfirmIcon(), func() {
		inputData := strings.TrimSpace(input.Text)
		if inputData == "" {
			dialog.ShowError(fmt.Errorf("请输入P7B证书链数据"), fyne.CurrentApp().Driver().AllWindows()[0])
			return
		}

		// 保存到历史记录
		util.GetHistoryDB().AddHistory("🔗 P7B证书链", inputData)
		if historyManager := GetGlobalHistoryManager(); historyManager != nil {
			historyManager.LoadHistoryForTab("🔗 P7B证书链")
		}

		// 清除旧内容并显示进度
		detail.RemoveAll()
		statusLabel.SetText("正在解析P7B证书链...")
		progressBar.Show()
		progressBar.SetValue(0.1)
		detail.Add(statusLabel)
		detail.Add(progressBar)
		detail.Refresh()

		go func() {
			fyne.Do(func() {
				statusLabel.SetText("正在解码并提取证书链...")
				progressBar.SetValue(0.4)
			})

			p7b, err := helper.ParsePKCS7Detailed([]byte(inputData))
			if err != nil {
				fyne.Do(func() {
					progressBar.Hide()
					dialog.ShowError(fmt.Errorf("P7B证书链解析失败: %v", err), fyne.CurrentApp().Driver().AllWindows()[0])
					statusLabel.SetText("P7B解析失败")
				})
				return
			}

			fyne.Do(func() {
				statusLabel.SetText("正在显示结果...")
				progressBar.SetValue(0.9)

				detail.RemoveAll()
				showParsedP7bInfo(p7b, detail)

				progressBar.Hide()
				detail.Refresh()
			})
		}()
	})

	//清除按钮
	clear := widget.NewButtonWithIcon("清除", theme.CancelIcon(), func() {
		input.SetText("")
		detail.RemoveAll()
		detail.Refresh()
	})

	//对所有按钮进行表格化
	allButton := container.New(layout.NewGridLayout(2), confirm, clear)
	structure.Add(allButton)
	structure.Add(detail)

	// 使用带滚动条的容器包装
	scrollContainer := container.NewScroll(structure)
	scrollContainer.SetMinSize(fyne.NewSize(600, 400))
	return container.NewMax(scrollContainer)
}

// showParsedP7bInfo 显示增强版 P7B 证书链信息（完整展示抗量子 OID 与公钥字节）
func showParsedP7bInfo(p7b *helper.ParsedPKCS7, box *fyne.Container) {
	infoTitle := widget.NewLabel("P7B证书链信息:")
	infoTitle.TextStyle = fyne.TextStyle{Bold: true}
	box.Add(infoTitle)

	certCount := widget.NewLabel(fmt.Sprintf("证书数量: %d", len(p7b.Certificates)))
	box.Add(certCount)

	crlCount := widget.NewLabel(fmt.Sprintf("CRL数量: %d", len(p7b.CRLs)))
	box.Add(crlCount)

	if len(p7b.Content) > 0 {
		contentInfo := widget.NewLabel(fmt.Sprintf("内容长度: %d 字节", len(p7b.Content)))
		box.Add(contentInfo)
	}

	for i, cert := range p7b.Certificates {
		box.Add(widget.NewSeparator())
		certTitle := widget.NewLabel(fmt.Sprintf("证书 #%d — %s", i+1, cert.Subject))
		certTitle.TextStyle = fyne.TextStyle{Bold: true}
		box.Add(certTitle)

		keys, value, rawCopyMap := buildParsedCertificateDetail(cert)
		showCertificateDetailWithRawCopy(keys, value, rawCopyMap, box)

		if len(cert.ExtensionDetails) > 0 {
			extensionKeys, extensionValues := buildParsedCertificateExtensions(cert)
			showCertificateExtensions(extensionKeys, extensionValues, box)
		}
	}

	showParsedCertificateChainValidation(p7b.Certificates, box)
	box.Refresh()
}

// showParsedCertificateChainValidation 展示证书链验证结果（兼容抗量子证书链结构关联检查）
func showParsedCertificateChainValidation(certificates []*helper.ParsedCertificate, box *fyne.Container) {
	box.Add(widget.NewSeparator())
	validationTitle := widget.NewLabel("证书链验证:")
	validationTitle.TextStyle = fyne.TextStyle{Bold: true}
	box.Add(validationTitle)

	validationResult := validateParsedCertificateChain(certificates)

	validationEntry := widget.NewMultiLineEntry()
	validationEntry.SetText(validationResult)
	validationEntry.Wrapping = fyne.TextWrapWord
	validationEntry.Resize(fyne.NewSize(400, 200))
	expected := validationResult
	validationEntry.OnChanged = func(s string) {
		if s == expected {
			return
		}
		validationEntry.SetText(expected)
	}

	box.Add(validationEntry)
	box.Refresh()
}

func validateParsedCertificateChain(certificates []*helper.ParsedCertificate) string {
	if len(certificates) == 0 {
		return "证书链为空"
	}
	if len(certificates) == 1 {
		cert := certificates[0]
		now := time.Now()
		validity := "✅ 证书在有效期内"
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			validity = "❌ 证书不在有效期内"
		}
		return fmt.Sprintf("单张证书（无需多级链验证）\n主体: %s\n算法: %s\n状态: %s", cert.Subject, cert.PublicKey.Summary, validity)
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("证书链验证结果（共 %d 张证书）:\n\n", len(certificates)))

	now := time.Now()
	for i := 0; i < len(certificates)-1; i++ {
		childCert := certificates[i]
		parentCert := certificates[i+1]

		sb.WriteString(fmt.Sprintf("验证证书 #%d (%s) -> #%d (%s):\n", i+1, childCert.Subject, i+2, parentCert.Subject))
		sigSummary, structSummary := helper.CheckParentChildRelation(childCert, parentCert)
		sb.WriteString("  " + structSummary + "\n")
		sb.WriteString("  " + sigSummary + "\n")

		if now.Before(childCert.NotBefore) || now.After(childCert.NotAfter) {
			sb.WriteString("  ❌ 子证书不在有效期内\n")
		} else {
			sb.WriteString("  ✅ 子证书在有效期内\n")
		}
		sb.WriteString("\n")
	}

	lastCert := certificates[len(certificates)-1]
	sb.WriteString(fmt.Sprintf("链末证书 #%d (%s):\n", len(certificates), lastCert.Subject))
	if lastCert.Subject == lastCert.Issuer {
		sb.WriteString("  ✅ 自签名根证书（主体与颁发者一致）\n")
	} else {
		sb.WriteString("  ℹ️ 中间证书（颁发者为外部上级 CA）\n")
	}
	if now.Before(lastCert.NotBefore) || now.After(lastCert.NotAfter) {
		sb.WriteString("  ❌ 不在有效期内\n")
	} else {
		sb.WriteString("  ✅ 在有效期内\n")
	}

	return sb.String()
}

package window

import (
	"HeTu/util"
	"fmt"
	"net/url"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	_ "github.com/lengzhao/font/autoload" //这个可以让你识别中文
)

// 定义标签页名称常量
const (
	CoderTab       = "🔄 编码转换"
	CertificateTab = "🏆 证书解析"
	Asn1Tab        = "🌳 ASN.1结构"
	KeyTab         = "🗝️ 密钥工具"
	EnvelopTab     = "📦 信封解析"
	P10Tab         = "📝 P10请求"
	P12Tab         = "🎫 P12证书"
	P7bTab         = "🔗 P7B证书链"
	CrlTab         = "📜 CRL列表"
	FormatTab      = "📄 JSON/XML"
	TOTP           = "📄 TOTP"
	ShamirTab      = "🧩 Shamir"
)

// 全局历史记录管理器引用
var (
	globalHistoryManager *HistoryManager
	historyManagerMutex  sync.RWMutex
)

// GetGlobalHistoryManager 获取全局历史记录管理器
func GetGlobalHistoryManager() *HistoryManager {
	historyManagerMutex.RLock()
	defer historyManagerMutex.RUnlock()
	return globalHistoryManager
}

// SetGlobalHistoryManager 设置全局历史记录管理器
func SetGlobalHistoryManager(manager *HistoryManager) {
	historyManagerMutex.Lock()
	defer historyManagerMutex.Unlock()
	globalHistoryManager = manager
}

func NewWindow() {
	myApp := app.New()
	// 设置应用主题为深色主题
	myApp.Settings().SetTheme(theme.DefaultTheme())

	// 创建一个窗口对象
	myWindow := myApp.NewWindow("🔐 HeTu - 密码学工具箱")
	// 设置窗口图标（可选）
	// myWindow.SetIcon(resourceIconPng)

	// 创建共享输入框，用于接收拖拽文件内容
	sharedInput := createSharedInput()

	// 设置文件拖拽处理函数
	myWindow.SetOnDropped(func(pos fyne.Position, uris []fyne.URI) {
		if len(uris) > 0 {
			filePath := uris[0].Path()
			// 读取文件内容
			content, err := util.ReadFileContent(filePath)
			if err != nil {
				sharedInput.SetText("文件读取错误: " + err.Error())
				return
			}

			// 判断内容是否为ASCII或汉字
			if util.IsASCIIOrChinese(content) {
				// 如果是ASCII或汉字，直接显示
				sharedInput.SetText(string(content))
			} else {
				// 否则进行base64编码
				encodedContent := util.Base64EncodeToString(content)
				sharedInput.SetText(encodedContent)
			}
		}
	})

	body := newBody(sharedInput)
	myWindow.SetContent(body)
	myWindow.Resize(fyne.Size{1000, 700}) // 增大窗口尺寸
	myWindow.CenterOnScreen()             // 窗口居中显示
	myWindow.ShowAndRun()
}

func newBody(sharedInput *widget.Entry) *fyne.Container {
	// 创建美化的表头区域
	headerContainer := createHeader()

	// 创建主要内容区域（传入共享输入框）
	mainContent := createMainContent(sharedInput)

	// 创建底部状态栏
	footerContainer := createFooter()

	// 整体布局采用边框布局
	body := container.NewBorder(
		headerContainer, // 顶部
		footerContainer, // 底部
		nil,             // 左侧
		nil,             // 右侧
		mainContent,     // 中心内容
	)

	return body
}

// 创建美化的表头
func createHeader() *fyne.Container {
	// 项目标题
	titleLabel := widget.NewLabelWithStyle("🔐 HeTu", fyne.TextAlignCenter, fyne.TextStyle{
		Bold: true,
	})
	titleLabel.TextStyle.Bold = true

	// 副标题
	//subTitle := widget.NewLabelWithStyle("可视化密码学操作平台", fyne.TextAlignCenter, fyne.TextStyle{
	//	Italic: true,
	//})

	// GitHub链接
	url, _ := url.Parse("https://github.com/zaneway/HeTu")
	githubLink := widget.NewHyperlink("欢迎访问本工具的开源代码网站", url)

	// 时间显示
	timeLabel := refreshTimeSeconds()
	timeLabel.TextStyle = fyne.TextStyle{Monospace: true}

	// 表头布局
	//headerTop := container.NewVBox(
	//	titleLabel,
	//	subTitle,
	//)

	headerBottom := container.NewBorder(
		nil, nil,
		container.NewCenter(githubLink),
		timeLabel,
		nil, // 移除中心位置的分隔线
	)

	headerContainer := container.NewVBox(
		//container.NewPadded(headerTop),
		headerBottom,
	)

	return headerContainer
}

// 创建全局共享的输入框
func createSharedInput() *widget.Entry {
	input := widget.NewMultiLineEntry()
	input.SetPlaceHolder("📝 请输入 Base64/Hex 格式的数据进行解析，或拖拽文件到此处...")
	input.Wrapping = fyne.TextWrapWord
	input.SetMinRowsVisible(2)
	return input
}

// 创建主要内容区域（左侧可折叠导航栏 + 右侧支持折叠与上下拖拽的输入/结果分栏）
func createMainContent(sharedInput *widget.Entry) *fyne.Container {
	// 定义各标签页的占位符文本
	placeholders := map[string]string{
		CoderTab:       "📝 请输入 Base64/Hex 格式的数据进行编码转换，或拖拽文件到此处...",
		CertificateTab: "📝 请输入 Base64/Hex 格式的证书数据进行解析，或拖拽证书文件到此处...",
		Asn1Tab:        "📝 请输入 Base64/Hex 格式的 ASN.1 数据进行解析，或拖拽文件到此处...",
		EnvelopTab:     "📝 请输入 Base64/Hex 格式的信封数据 (GMT-0009)，或拖拽文件到此处...",
		P10Tab:         "📝 请输入 Base64/Hex 格式的 P10 证书签名请求数据，或拖拽P10文件到此处...",
		P12Tab:         "📝 请输入 Base64/Hex 格式的证书数据生成 PFX 文件，或拖拽证书文件到此处...",
		P7bTab:         "📝 请输入 Base64/Hex 格式的 P7B 证书链数据，或拖拽P7B文件到此处...",
		CrlTab:         "📝 请输入 Base64/Hex 格式的 CRL 数据，或拖拽CRL文件到此处...",
		FormatTab:      "📝 请输入 JSON 或 XML 数据进行格式化，或拖拽文件到此处...",
		ShamirTab:      "📝 请输入要拆分的秘密数据...",
	}

	// 创建历史记录下拉框与管理器
	historySelect := widget.NewSelect([]string{}, func(selected string) {})
	historySelect.PlaceHolder = "📖 历史记录"

	historyManager := NewHistoryManager(historySelect, sharedInput)
	SetGlobalHistoryManager(historyManager)

	clearHistoryBtn := widget.NewButtonWithIcon("", theme.DeleteIcon(), func() {
		dialog.ShowConfirm("确认清除", "确定要清除当前标签页的所有历史记录吗？",
			func(confirmed bool) {
				if confirmed {
					if err := historyManager.ClearHistory(); err != nil {
						dialog.ShowError(fmt.Errorf("清除历史记录失败: %v", err), fyne.CurrentApp().Driver().AllWindows()[0])
					}
				}
			}, fyne.CurrentApp().Driver().AllWindows()[0])
	})

	historySelect.OnChanged = func(selected string) {
		historyManager.SelectHistory(selected)
	}

	// 创建左侧导航栏与主内容容器
	sidebar, contentContainer := createSidebarNavigation(sharedInput, placeholders, historyManager)

	// 设置默认占位符并加载初始历史记录
	sharedInput.SetPlaceHolder(placeholders[CoderTab])
	historyManager.LoadHistoryForTab(CoderTab)

	// 输入区标题摘要（收起时显示当前已输入字符数）
	inputTitleLabel := widget.NewLabelWithStyle("📋 数据输入区", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	updateInputTitle := func(collapsed bool) {
		n := len(sharedInput.Text)
		if collapsed {
			if n > 0 {
				inputTitleLabel.SetText(fmt.Sprintf("📋 输入区 (已收起 · %d 字符)", n))
			} else {
				inputTitleLabel.SetText("📋 输入区 (已收起)")
			}
		} else {
			inputTitleLabel.SetText("📋 数据输入区")
		}
	}

	// 右侧工作区：展开时为 VSplit（可上下拖拽调节比例），收起时为 Border（顶部仅留一行）
	rightHost := container.NewStack()
	isInputCollapsed := false
	savedSplitOffset := 0.22

	var toggleInputBtn *widget.Button
	var activeVSplit *container.Split

	// 顶部单行输入工具栏（标题 + 历史记录下拉 + 清空历史 + 收起/展开按钮）
	buildInputHeader := func() *fyne.Container {
		return container.NewBorder(
			nil, nil,
			inputTitleLabel,
			container.NewHBox(clearHistoryBtn, toggleInputBtn),
			historySelect,
		)
	}

	rebuildRightWorkspace := func() {
		updateInputTitle(isInputCollapsed)
		headerBar := buildInputHeader()
		rightHost.RemoveAll()

		if isInputCollapsed {
			activeVSplit = nil
			collapsedLayout := container.NewBorder(
				container.NewVBox(headerBar, widget.NewSeparator()),
				nil, nil, nil,
				contentContainer,
			)
			rightHost.Add(collapsedLayout)
		} else {
			inputPane := container.NewBorder(headerBar, nil, nil, nil, sharedInput)
			vSplit := container.NewVSplit(
				container.New(flexibleSplitPaneLayout{minWidth: 200, minHeight: 76}, inputPane),
				container.New(flexibleSplitPaneLayout{minWidth: 200, minHeight: 160}, contentContainer),
			)
			vSplit.SetOffset(savedSplitOffset)
			activeVSplit = vSplit
			rightHost.Add(vSplit)
		}
		rightHost.Refresh()
	}

	toggleInputBtn = widget.NewButtonWithIcon("收起输入", theme.MenuDropUpIcon(), func() {
		if !isInputCollapsed && activeVSplit != nil {
			savedSplitOffset = activeVSplit.Offset
		}
		isInputCollapsed = !isInputCollapsed
		if isInputCollapsed {
			toggleInputBtn.SetText("展开输入")
			toggleInputBtn.SetIcon(theme.MenuExpandIcon())
		} else {
			toggleInputBtn.SetText("收起输入")
			toggleInputBtn.SetIcon(theme.MenuDropUpIcon())
		}
		rebuildRightWorkspace()
	})

	originalOnChanged := sharedInput.OnChanged
	sharedInput.OnChanged = func(s string) {
		if originalOnChanged != nil {
			originalOnChanged(s)
		}
		if isInputCollapsed {
			updateInputTitle(true)
		}
	}

	rebuildRightWorkspace()

	// 整体主体：左侧导航栏 + 右侧工作区
	mainContent := container.NewBorder(
		nil,       // 顶部
		nil,       // 底部
		sidebar,   // 左侧功能导航栏
		nil,       // 右侧
		rightHost, // 主工作区（可折叠/拖拽输入区 + 功能内容）
	)

	return container.NewPadded(mainContent)
}

// 创建底部状态栏
func createFooter() *fyne.Container {
	// 版本信息
	versionLabel := widget.NewLabel("v1.0.16")
	versionLabel.TextStyle = fyne.TextStyle{Italic: true}

	// 状态信息
	statusLabel := widget.NewLabel("✅ 完美")
	statusLabel.TextStyle = fyne.TextStyle{Monospace: true}

	// 底部布局
	footerContainer := container.NewBorder(
		widget.NewSeparator(), // 顶部分隔线
		nil,                   // 底部
		versionLabel,          // 左侧版本信息
		statusLabel,           // 右侧状态信息
		widget.NewLabel("河图洛书 - 探索密码学的奥秘"), // 中心文本
	)

	return container.NewPadded(footerContainer)
}

// createSidebarNavigation 创建左侧竖排功能导航栏（支持一键折叠收起以腾出横向空间）与右侧内容容器
func createSidebarNavigation(sharedInput *widget.Entry, placeholders map[string]string, historyManager *HistoryManager) (*fyne.Container, *fyne.Container) {
	tabItems := []struct {
		name    string
		icon    fyne.Resource
		content func() *fyne.Container
	}{
		{CoderTab, theme.ZoomInIcon(), func() *fyne.Container { return CoderStructure(sharedInput) }},
		{CertificateTab, theme.InfoIcon(), func() *fyne.Container { return CertificateStructure(sharedInput) }},
		{Asn1Tab, theme.ZoomInIcon(), func() *fyne.Container { return Asn1Structure(sharedInput) }},
		{EnvelopTab, theme.FolderIcon(), func() *fyne.Container { return SM2EnvelopedPfxStructure(sharedInput) }},
		{P12Tab, theme.AccountIcon(), func() *fyne.Container { return SM2PfxStructure(sharedInput) }},
		{P7bTab, theme.InfoIcon(), func() *fyne.Container { return P7bStructure(sharedInput) }},
		{CrlTab, theme.AccountIcon(), func() *fyne.Container { return CrlStructure(sharedInput) }},
		{FormatTab, theme.DocumentIcon(), func() *fyne.Container { return FormatStructure(sharedInput) }},
		{TOTP, theme.DocumentIcon(), func() *fyne.Container { return OTPStructure(sharedInput) }},
		{ShamirTab, theme.VisibilityIcon(), func() *fyne.Container { return ShamirStructure(sharedInput) }},
	}

	contentContainer := container.NewStack()
	if len(tabItems) > 0 {
		contentContainer.Add(tabItems[0].content())
	}

	var tabButtons []fyne.CanvasObject
	for i, item := range tabItems {
		index := i
		tabName := item.name
		contentFunc := item.content

		tabBtn := widget.NewButtonWithIcon(tabName, item.icon, func() {
			contentContainer.RemoveAll()
			contentContainer.Add(contentFunc())

			for j, btn := range tabButtons {
				if button, ok := btn.(*widget.Button); ok {
					if j == index {
						button.Importance = widget.HighImportance
					} else {
						button.Importance = widget.MediumImportance
					}
					button.Refresh()
				}
			}

			if placeholder, exists := placeholders[tabName]; exists {
				sharedInput.SetPlaceHolder(placeholder)
				sharedInput.Refresh()
			}

			historyManager.SetCurrentTab(tabName)
			historyManager.LoadHistoryForTab(tabName)
			contentContainer.Refresh()
		})
		tabBtn.Alignment = widget.ButtonAlignLeading

		if i == 0 {
			tabBtn.Importance = widget.HighImportance
		} else {
			tabBtn.Importance = widget.MediumImportance
		}

		tabButtons = append(tabButtons, tabBtn)
	}

	navList := container.NewVScroll(container.NewVBox(tabButtons...))
	navTitle := widget.NewLabelWithStyle("🧭 功能模块", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})

	sidebarHost := container.NewStack()
	isNavCollapsed := false

	var collapseNavBtn *widget.Button
	var expandNavBtn *widget.Button

	rebuildSidebar := func() {
		sidebarHost.RemoveAll()
		if isNavCollapsed {
			slimBar := container.NewBorder(
				expandNavBtn, nil, nil, widget.NewSeparator(),
				nil,
			)
			sidebarHost.Add(slimBar)
		} else {
			navHeader := container.NewBorder(nil, nil, navTitle, collapseNavBtn, nil)
			expandedBar := container.NewBorder(
				container.NewVBox(navHeader, widget.NewSeparator()),
				nil, nil,
				widget.NewSeparator(),
				navList,
			)
			sidebarHost.Add(container.New(flexibleSplitPaneLayout{minWidth: 148, minHeight: 200}, expandedBar))
		}
		sidebarHost.Refresh()
	}

	collapseNavBtn = widget.NewButtonWithIcon("", theme.NavigateBackIcon(), func() {
		isNavCollapsed = true
		rebuildSidebar()
	})
	expandNavBtn = widget.NewButtonWithIcon("", theme.NavigateNextIcon(), func() {
		isNavCollapsed = false
		rebuildSidebar()
	})

	rebuildSidebar()
	return sidebarHost, contentContainer
}

func refreshTimeSeconds() *widget.Label {
	//填充当前时间
	nowTime := widget.NewLabel(time.Now().Format(util.DateTime))
	//异步线程更新时间
	go func() {
		for range time.Tick(time.Second) {
			// 使用 fyne.Do 确保在正确的线程中更新 UI
			fyne.Do(func() {
				nowTime.SetText(time.Now().Format(util.DateTime))
			})
		}
	}()
	return nowTime
}

// HistoryManager 历史记录管理器
type HistoryManager struct {
	currentTab   string
	historyMap   map[string][]util.HistoryRecord
	selectWidget *widget.Select
	inputWidget  *widget.Entry
	// 为每个标签页维护一个显示文本到完整内容的映射
	displayTextMap map[string]map[string]string
}

// NewHistoryManager 创建历史记录管理器
func NewHistoryManager(selectWidget *widget.Select, inputWidget *widget.Entry) *HistoryManager {
	return &HistoryManager{
		currentTab:     CoderTab,
		historyMap:     make(map[string][]util.HistoryRecord),
		selectWidget:   selectWidget,
		inputWidget:    inputWidget,
		displayTextMap: make(map[string]map[string]string),
	}
}

// SetCurrentTab 设置当前标签页
func (hm *HistoryManager) SetCurrentTab(tabName string) {
	hm.currentTab = tabName
}

// LoadHistoryForTab 加载指定标签页的历史记录
func (hm *HistoryManager) LoadHistoryForTab(tabName string) {
	// 从数据库获取历史记录
	records, err := util.GetHistoryDB().GetHistory(tabName, 20) // 获取最近20条记录
	if err != nil {
		// 如果获取失败，不显示历史记录
		return
	}

	// 保存到内存缓存
	hm.historyMap[tabName] = records

	// 初始化当前标签页的显示文本映射
	hm.displayTextMap[tabName] = make(map[string]string)

	// 清空历史记录下拉框
	hm.selectWidget.Options = []string{"📖 历史记录"}

	// 添加历史记录到下拉框
	for _, record := range records {
		// 截取内容的前50个字符作为显示文本
		contentText := record.Content
		if len(contentText) > 50 {
			contentText = contentText[:50] + "..."
		}

		// 格式化时间（只显示月-日 时:分）
		timeText := record.CreatedAt.Format("01-02 15:04")

		// 构造显示文本（时间 + 内容）
		displayText := fmt.Sprintf("[%s] %s", timeText, contentText)

		// 处理重复显示文本的情况
		originalDisplayText := displayText
		counter := 1
		for {
			// 检查是否已存在相同的显示文本
			_, exists := hm.displayTextMap[tabName][displayText]
			if !exists {
				break
			}
			// 如果存在，添加计数器后缀
			counter++
			if len(originalDisplayText) > 45 {
				displayText = originalDisplayText[:45] + fmt.Sprintf("..%d", counter)
			} else {
				displayText = originalDisplayText + fmt.Sprintf(" #%d", counter)
			}
		}

		// 保存显示文本到完整内容的映射（只保存内容，不保存时间）
		hm.displayTextMap[tabName][displayText] = record.Content
		hm.selectWidget.Options = append(hm.selectWidget.Options, displayText)
	}

	// 更新下拉框
	hm.selectWidget.Refresh()
}

// SaveHistory 保存历史记录
func (hm *HistoryManager) SaveHistory(content string) {
	if content != "" {
		util.GetHistoryDB().AddHistory(hm.currentTab, content)
		// 重新加载历史记录
		hm.LoadHistoryForTab(hm.currentTab)
	}
}

// ClearHistory 清除当前标签页的历史记录
func (hm *HistoryManager) ClearHistory() error {
	err := util.GetHistoryDB().ClearHistory(hm.currentTab)
	if err != nil {
		return err
	}
	// 重新加载历史记录
	hm.LoadHistoryForTab(hm.currentTab)
	return nil
}

// SelectHistory 选择历史记录
func (hm *HistoryManager) SelectHistory(selected string) {
	if selected != "" && selected != "📖 历史记录" {
		// 直接使用显示文本映射获取完整内容
		if contentMap, exists := hm.displayTextMap[hm.currentTab]; exists {
			if content, exists := contentMap[selected]; exists {
				hm.inputWidget.SetText(content)
			}
		}
	}
}

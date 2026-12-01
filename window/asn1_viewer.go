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
)

// ASN1ExplorerController 可复用的交互式分栏 ASN.1 语法树控制器（供「ASN.1结构」与「证书解析」页签共同使用）
type ASN1ExplorerController struct {
	Container *fyne.Container
	SelectOID func(oid string) bool
}

// flexibleSplitPaneLayout 允许 HSplit 中间分隔条自由左右拖拽缩放，避免被子组件自然最小宽度锁死
type flexibleSplitPaneLayout struct {
	minWidth  float32
	minHeight float32
}

func (l flexibleSplitPaneLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	for _, obj := range objects {
		obj.Move(fyne.NewPos(0, 0))
		obj.Resize(size)
	}
}

func (l flexibleSplitPaneLayout) MinSize(_ []fyne.CanvasObject) fyne.Size {
	return fyne.NewSize(l.minWidth, l.minHeight)
}

func wrapFlexibleSplitPane(content fyne.CanvasObject, minWidth float32) *fyne.Container {
	return container.New(flexibleSplitPaneLayout{minWidth: minWidth, minHeight: 140}, content)
}

type asn1TreeEntry struct {
	uid        string
	parentUID  string
	node       *helper.ASN1Node
	pathText   string
	rowLabel   string
	searchBlob string
}

// NewASN1Explorer 构建左树右详情的分栏式 ASN.1 查看器（支持一键全展开/收起、智能展开关键层、实时搜索过滤、Hex+ASCII 对照与多格式复制）
func NewASN1Explorer(rootNode helper.ASN1Node, totalBytes int) *ASN1ExplorerController {
	entries := make(map[string]*asn1TreeEntry)
	allChildren := make(map[string][]string)
	filteredChildren := make(map[string][]string)
	var orderedUIDs []string

	var indexTree func(n *helper.ASN1Node, uid, parentUID, pathPrefix string)
	indexTree = func(n *helper.ASN1Node, uid, parentUID, pathPrefix string) {
		titlePart := getNodeShortTitle(n)
		curPath := titlePart
		if pathPrefix != "" {
			curPath = pathPrefix + " › " + titlePart
		}
		rowText := formatASN1TreeRow(n)
		searchBlob := strings.ToLower(strings.Join([]string{
			rowText,
			n.SemanticLabel,
			n.OID,
			n.InlineSummary,
			n.Value,
			n.DetailInterpretation,
		}, " "))

		entries[uid] = &asn1TreeEntry{
			uid:        uid,
			parentUID:  parentUID,
			node:       n,
			pathText:   curPath,
			rowLabel:   rowText,
			searchBlob: searchBlob,
		}
		orderedUIDs = append(orderedUIDs, uid)

		for i, child := range n.Children {
			childUID := fmt.Sprintf("%s/%d", uid, i)
			allChildren[uid] = append(allChildren[uid], childUID)
			indexTree(child, childUID, uid, curPath)
		}
	}

	rootCopy := rootNode
	indexTree(&rootCopy, "n0", "", "")
	allChildren[""] = []string{"n0"}

	copyChildrenMap := func(src map[string][]string) map[string][]string {
		dst := make(map[string][]string, len(src))
		for k, v := range src {
			cp := make([]string, len(v))
			copy(cp, v)
			dst[k] = cp
		}
		return dst
	}
	filteredChildren = copyChildrenMap(allChildren)

	// 右侧检查器组件
	pathLabel := widget.NewLabel("点击左侧任意节点查看完整解析结果")
	pathLabel.Wrapping = fyne.TextWrapWord
	pathLabel.TextStyle = fyne.TextStyle{Bold: true}

	metaLabel := widget.NewLabel(fmt.Sprintf("总大小: %d 字节 | 节点总数: %d | 最大深度: %d",
		totalBytes, len(orderedUIDs), getMaxDepth(rootNode)))
	metaLabel.Wrapping = fyne.TextWrapWord
	metaLabel.TextStyle = fyne.TextStyle{Monospace: true}

	decodedEntry := widget.NewMultiLineEntry()
	decodedEntry.Wrapping = fyne.TextWrapWord

	hexEntry := widget.NewMultiLineEntry()
	hexEntry.Wrapping = fyne.TextWrapOff
	hexEntry.TextStyle = fyne.TextStyle{Monospace: true}

	var currentSelected *asn1TreeEntry
	setReadOnlyEntry := func(entry *widget.Entry, text string) {
		entry.OnChanged = nil
		entry.SetText(text)
		expected := text
		entry.OnChanged = func(s string) {
			if s == expected {
				return
			}
			entry.SetText(expected)
		}
	}

	var tree *widget.Tree
	var syncToggleButtons func()
	suppressBranchSync := false
	hexTabActive := false
	hexDirty := true

	renderHexForCurrent := func() {
		if currentSelected == nil || currentSelected.node == nil {
			return
		}
		n := currentSelected.node
		hexTarget := n.Content
		hexTitle := fmt.Sprintf("内容字节 (Content, %d 字节, 起始偏移 +%d):\n", len(n.Content), n.Offset+n.HeaderLen)
		if len(hexTarget) == 0 && len(n.FullBytes) > 0 {
			hexTarget = n.FullBytes
			hexTitle = fmt.Sprintf("完整 TLV 字节 (FullBytes, %d 字节, 起始偏移 +%d):\n", len(n.FullBytes), n.Offset)
		}
		hexText := hexTitle + helper.FormatHexBlockPreview(hexTarget, 512, true)
		setReadOnlyEntry(hexEntry, hexText)
		hexDirty = false
	}

	updateInspector := func(item *asn1TreeEntry) {
		currentSelected = item
		if item == nil || item.node == nil {
			return
		}
		n := item.node
		pathLabel.SetText("📍 " + item.pathText)

		classNames := map[int]string{0: "Universal", 1: "Application", 2: "Context-Specific", 3: "Private"}
		formType := "Primitive"
		if n.Constructed {
			formType = "Constructed"
		} else if n.Encapsulated {
			formType = "Primitive (内嵌 ASN.1)"
		}
		metaLabel.SetText(fmt.Sprintf("类型: %s | Tag: 0x%s (%s, %s) | 偏移: +%d (0x%04X) | 头 %dB + 内容 %dB = %dB",
			getRealTag(n.Tag), util.HexEncodeIntToString(n.Tag), classNames[n.Class], formType,
			n.Offset, n.Offset, n.HeaderLen, n.ContentLen, n.Length))

		if syncToggleButtons != nil {
			syncToggleButtons()
		}

		// 构建「解析值与语义」视图内容
		var valBuilder strings.Builder
		if n.SemanticLabel != "" {
			valBuilder.WriteString("【字段角色】 " + n.SemanticLabel + "\n")
		}
		if n.OID != "" {
			valBuilder.WriteString("【关联 OID】 " + n.OID + "\n")
		}
		if n.Error != "" {
			valBuilder.WriteString("【解析提示】 " + n.Error + "\n")
		}
		if n.DetailInterpretation != "" {
			valBuilder.WriteString("\n" + n.DetailInterpretation + "\n")
		} else if len(n.Children) > 0 {
			valBuilder.WriteString(fmt.Sprintf("\n包含 %d 个直接子项:\n", len(n.Children)))
			for idx, ch := range n.Children {
				if idx >= 50 {
					valBuilder.WriteString(fmt.Sprintf("  ... 其余 %d 项请在左侧树展开查看\n", len(n.Children)-50))
					break
				}
				valBuilder.WriteString(fmt.Sprintf("  [%d] %s\n", idx+1, formatASN1TreeRow(ch)))
			}
		} else {
			valBuilder.WriteString("\n【解析值】\n" + n.Value)
		}
		setReadOnlyEntry(decodedEntry, truncateLargeDisplayText(strings.TrimSpace(valBuilder.String()), 6000))

		// 懒渲染 Hex 视图：仅当用户正在看「Hex / ASCII 字节」页签时才立即渲染
		hexDirty = true
		if hexTabActive {
			renderHexForCurrent()
		}
	}

	// 计算树中最宽一行的模板文本：Fyne 的 widget.Tree 仅根据 CreateNode 返回模板测量横向滚动总宽度
	widestRowSample := "ASN.1 Node"
	maxVisualLen := len(widestRowSample)
	for _, uid := range orderedUIDs {
		lblText := entries[uid].rowLabel
		if len(lblText) > 320 {
			lblText = lblText[:320]
		}
		if len(lblText) > maxVisualLen {
			maxVisualLen = len(lblText)
			widestRowSample = lblText
		}
	}

	// 左侧虚拟化树组件
	tree = widget.NewTree(
		func(uid widget.TreeNodeID) []widget.TreeNodeID {
			return filteredChildren[uid]
		},
		func(uid widget.TreeNodeID) bool {
			return len(filteredChildren[uid]) > 0
		},
		func(branch bool) fyne.CanvasObject {
			lbl := widget.NewLabel(widestRowSample)
			lbl.Truncation = fyne.TextTruncateOff
			lbl.Wrapping = fyne.TextWrapOff
			return lbl
		},
		func(uid widget.TreeNodeID, branch bool, obj fyne.CanvasObject) {
			lbl := obj.(*widget.Label)
			if item, ok := entries[uid]; ok {
				lbl.SetText(item.rowLabel)
				if item.node.SemanticLabel != "" && (strings.HasPrefix(item.node.SemanticLabel, "Extension") ||
					strings.HasPrefix(item.node.SemanticLabel, "[关键]") ||
					strings.HasPrefix(item.node.SemanticLabel, "DeltaCertificateDescriptor") ||
					strings.HasPrefix(item.node.SemanticLabel, "Certificate")) {
					lbl.TextStyle = fyne.TextStyle{Bold: true}
				} else {
					lbl.TextStyle = fyne.TextStyle{}
				}
			}
		},
	)

	tree.OnSelected = func(uid widget.TreeNodeID) {
		if item, ok := entries[uid]; ok {
			updateInspector(item)
		}
	}

	// 判断当前可见树的所有分支是否已全部展开
	areAllBranchesOpen := func() bool {
		hasBranch := false
		for uid, kids := range filteredChildren {
			if uid == "" || len(kids) == 0 {
				continue
			}
			hasBranch = true
			if !tree.IsBranchOpen(uid) {
				return false
			}
		}
		return hasBranch
	}

	// 判断指定节点及其全部后代分支是否已完全展开
	var isSubtreeAllOpen func(uid string) bool
	isSubtreeAllOpen = func(uid string) bool {
		kids := filteredChildren[uid]
		if len(kids) == 0 {
			return false
		}
		if !tree.IsBranchOpen(uid) {
			return false
		}
		for _, ch := range kids {
			if len(filteredChildren[ch]) > 0 && !isSubtreeAllOpen(ch) {
				return false
			}
		}
		return true
	}

	var openSubtreeRec func(uid string)
	openSubtreeRec = func(uid string) {
		if len(filteredChildren[uid]) > 0 {
			tree.OpenBranch(uid)
			for _, ch := range filteredChildren[uid] {
				openSubtreeRec(ch)
			}
		}
	}

	var closeSubtreeRec func(uid string)
	closeSubtreeRec = func(uid string) {
		if len(filteredChildren[uid]) > 0 {
			for _, ch := range filteredChildren[uid] {
				closeSubtreeRec(ch)
			}
			tree.CloseBranch(uid)
		}
	}

	var allToggleBtn *widget.Button
	var subtreeToggleBtn *widget.Button

	syncToggleButtons = func() {
		if tree == nil {
			return
		}
		if allToggleBtn != nil {
			if areAllBranchesOpen() {
				allToggleBtn.SetText("收起全部")
				allToggleBtn.SetIcon(theme.MenuDropUpIcon())
			} else {
				allToggleBtn.SetText("展开全部")
				allToggleBtn.SetIcon(theme.MenuExpandIcon())
			}
		}
		if subtreeToggleBtn != nil {
			if currentSelected == nil || len(filteredChildren[currentSelected.uid]) == 0 {
				subtreeToggleBtn.SetText("展开子树")
				subtreeToggleBtn.SetIcon(theme.MenuExpandIcon())
				subtreeToggleBtn.Disable()
			} else {
				subtreeToggleBtn.Enable()
				if isSubtreeAllOpen(currentSelected.uid) {
					subtreeToggleBtn.SetText("收起子树")
					subtreeToggleBtn.SetIcon(theme.MenuDropUpIcon())
				} else {
					subtreeToggleBtn.SetText("展开子树")
					subtreeToggleBtn.SetIcon(theme.MenuExpandIcon())
				}
			}
		}
	}

	tree.OnBranchOpened = func(_ widget.TreeNodeID) {
		if !suppressBranchSync {
			syncToggleButtons()
		}
	}
	tree.OnBranchClosed = func(_ widget.TreeNodeID) {
		if !suppressBranchSync {
			syncToggleButtons()
		}
	}

	// 默认智能展开关键层级（批处理期间静默回调，避免 O(N^2) 重复刷新）
	expandKeyLevels := func() {
		suppressBranchSync = true
		tree.CloseAllBranches()
		for _, uid := range orderedUIDs {
			item := entries[uid]
			if item == nil || len(filteredChildren[uid]) == 0 {
				continue
			}
			// 展开前 3 层，以及扩展容器与 DeltaCertificateDescriptor
			if item.node.Depth <= 2 ||
				strings.HasPrefix(item.node.SemanticLabel, "extensions") ||
				strings.HasPrefix(item.node.SemanticLabel, "Extensions") ||
				strings.HasPrefix(item.node.SemanticLabel, "DeltaCertificateDescriptor") ||
				strings.Contains(item.node.OID, "1.2.156.112562.2.3.2.4") {
				tree.OpenBranch(uid)
			}
		}
		suppressBranchSync = false
		syncToggleButtons()
	}

	// 搜索过滤逻辑（匹配语义名、OID、预览值、解析值，并自动展开匹配链路）
	searchEntry := widget.NewEntry()
	searchEntry.SetPlaceHolder("🔍 搜索 OID / 字段名 / 文本内容...")
	matchCountLabel := widget.NewLabel(fmt.Sprintf("共 %d 节点", len(orderedUIDs)))

	applyFilter := func(query string) {
		q := strings.TrimSpace(strings.ToLower(query))
		if q == "" {
			filteredChildren = copyChildrenMap(allChildren)
			matchCountLabel.SetText(fmt.Sprintf("共 %d 节点", len(orderedUIDs)))
			tree.Refresh()
			expandKeyLevels()
			return
		}

		keep := make(map[string]bool)
		directMatches := 0
		var firstMatchUID string
		for _, uid := range orderedUIDs {
			it := entries[uid]
			if strings.Contains(it.searchBlob, q) {
				directMatches++
				if firstMatchUID == "" {
					firstMatchUID = uid
				}
				for cur := uid; cur != ""; cur = entries[cur].parentUID {
					keep[cur] = true
				}
				for _, ch := range allChildren[uid] {
					keep[ch] = true
				}
			}
		}

		nextMap := make(map[string][]string)
		if keep["n0"] {
			nextMap[""] = []string{"n0"}
		}
		for parent, kids := range allChildren {
			if parent == "" {
				continue
			}
			for _, kid := range kids {
				if keep[kid] {
					nextMap[parent] = append(nextMap[parent], kid)
				}
			}
		}
		filteredChildren = nextMap
		matchCountLabel.SetText(fmt.Sprintf("匹配 %d 处", directMatches))
		tree.Refresh()
		tree.OpenAllBranches()
		if firstMatchUID != "" {
			tree.Select(firstMatchUID)
			tree.ScrollTo(firstMatchUID)
		}
		syncToggleButtons()
	}
	searchEntry.OnChanged = applyFilter

	// 顶部树操作工具栏：[展开全部/收起全部] [展开子树/收起子树] [展开关键层]
	allToggleBtn = widget.NewButtonWithIcon("展开全部", theme.MenuExpandIcon(), func() {
		suppressBranchSync = true
		if areAllBranchesOpen() {
			tree.CloseAllBranches()
			hasChildBranch := false
			for _, ch := range filteredChildren["n0"] {
				if len(filteredChildren[ch]) > 0 {
					hasChildBranch = true
					break
				}
			}
			if hasChildBranch {
				tree.OpenBranch("n0")
			}
		} else {
			tree.OpenAllBranches()
		}
		suppressBranchSync = false
		syncToggleButtons()
	})

	subtreeToggleBtn = widget.NewButtonWithIcon("展开子树", theme.MenuExpandIcon(), func() {
		if currentSelected == nil || len(filteredChildren[currentSelected.uid]) == 0 {
			return
		}
		suppressBranchSync = true
		if isSubtreeAllOpen(currentSelected.uid) {
			closeSubtreeRec(currentSelected.uid)
		} else {
			openSubtreeRec(currentSelected.uid)
		}
		suppressBranchSync = false
		syncToggleButtons()
	})

	keyLevelBtn := widget.NewButtonWithIcon("展开关键层", theme.VisibilityIcon(), func() {
		expandKeyLevels()
	})

	treeActionRow := container.NewBorder(
		nil, nil,
		container.NewHBox(allToggleBtn, subtreeToggleBtn, keyLevelBtn),
		matchCountLabel,
		nil,
	)

	leftPane := container.NewBorder(
		container.NewVBox(treeActionRow, searchEntry, widget.NewSeparator()),
		nil, nil, nil,
		tree,
	)

	// 右侧底部一键复制按钮栏
	copyToClip := func(content string) {
		if content == "" {
			return
		}
		winList := fyne.CurrentApp().Driver().AllWindows()
		if len(winList) > 0 {
			winList[0].Clipboard().SetContent(content)
		}
	}

	copyValBtn := widget.NewButtonWithIcon("复制解析值", theme.ContentCopyIcon(), func() {
		copyToClip(decodedEntry.Text)
	})
	copyContentHexBtn := widget.NewButtonWithIcon("复制内容Hex", theme.ContentCopyIcon(), func() {
		if currentSelected != nil && currentSelected.node != nil {
			copyToClip(hex.EncodeToString(currentSelected.node.Content))
		}
	})
	copyFullHexBtn := widget.NewButtonWithIcon("复制完整TLV(Hex)", theme.ContentCopyIcon(), func() {
		if currentSelected != nil && currentSelected.node != nil {
			copyToClip(hex.EncodeToString(currentSelected.node.FullBytes))
		}
	})
	copyB64Btn := widget.NewButtonWithIcon("复制Base64", theme.ContentCopyIcon(), func() {
		if currentSelected != nil && currentSelected.node != nil {
			copyToClip(base64.StdEncoding.EncodeToString(currentSelected.node.FullBytes))
		}
	})

	decodedTab := container.NewTabItemWithIcon("📖 解析值与语义", theme.DocumentIcon(), decodedEntry)
	hexTab := container.NewTabItemWithIcon("🔢 Hex / ASCII 字节", theme.GridIcon(), hexEntry)
	inspectorTabs := container.NewAppTabs(decodedTab, hexTab)
	inspectorTabs.OnSelected = func(ti *container.TabItem) {
		hexTabActive = (ti == hexTab)
		if hexTabActive && hexDirty {
			renderHexForCurrent()
		}
	}

	metaBox := container.NewVScroll(container.NewVBox(pathLabel, metaLabel))
	rightVSplit := container.NewVSplit(
		container.New(flexibleSplitPaneLayout{minWidth: 160, minHeight: 36}, metaBox),
		container.New(flexibleSplitPaneLayout{minWidth: 160, minHeight: 120}, inspectorTabs),
	)
	rightVSplit.SetOffset(0.18)

	copyBtnGrid := container.NewAdaptiveGrid(4, copyValBtn, copyContentHexBtn, copyFullHexBtn, copyB64Btn)
	rightPane := container.NewBorder(
		nil,
		container.NewVBox(widget.NewSeparator(), copyBtnGrid),
		nil, nil,
		rightVSplit,
	)

	split := container.NewHSplit(
		wrapFlexibleSplitPane(leftPane, 160),
		wrapFlexibleSplitPane(rightPane, 160),
	)
	split.SetOffset(0.50)

	// 初始化默认展开状态并选中根节点
	expandKeyLevels()
	if rootEntry, ok := entries["n0"]; ok {
		updateInspector(rootEntry)
		tree.Select("n0")
	}

	selectOID := func(targetOID string) bool {
		if targetOID == "" {
			return false
		}
		if searchEntry.Text != "" {
			searchEntry.SetText("")
		}
		for _, uid := range orderedUIDs {
			it := entries[uid]
			if it.node != nil && it.node.OID == targetOID {
				for cur := uid; cur != ""; cur = entries[cur].parentUID {
					if len(filteredChildren[cur]) > 0 {
						tree.OpenBranch(cur)
					}
				}
				// 同时展开该节点下一层（例如 Extension 展开到 extnValue / DeltaCertificateDescriptor）
				for _, ch := range filteredChildren[uid] {
					if len(filteredChildren[ch]) > 0 {
						tree.OpenBranch(ch)
					}
				}
				tree.Select(uid)
				tree.ScrollTo(uid)
				return true
			}
		}
		return false
	}

	return &ASN1ExplorerController{
		Container: container.NewMax(split),
		SelectOID: selectOID,
	}
}

func getNodeShortTitle(n *helper.ASN1Node) string {
	if n == nil {
		return ""
	}
	if n.SemanticLabel != "" {
		return n.SemanticLabel
	}
	return getRealTag(n.Tag)
}

func formatASN1TreeRow(n *helper.ASN1Node) string {
	if n == nil {
		return ""
	}
	icon := iconForASN1Node(n)
	typeName := getRealTag(n.Tag)

	var title string
	if n.SemanticLabel != "" {
		title = fmt.Sprintf("%s %s · %s", icon, n.SemanticLabel, typeName)
	} else {
		title = fmt.Sprintf("%s %s", icon, typeName)
	}

	if n.Error != "" {
		return fmt.Sprintf("❌ %s — %s [%dB]", title, n.Error, n.Length)
	}
	if n.InlineSummary != "" {
		return fmt.Sprintf("%s  —  %s  [%dB]", title, n.InlineSummary, n.Length)
	}
	return fmt.Sprintf("%s  [%dB]", title, n.Length)
}

func iconForASN1Node(n *helper.ASN1Node) string {
	if n.Error != "" {
		return "❌"
	}
	if strings.Contains(n.SemanticLabel, "DeltaCertificateDescriptor") || strings.Contains(n.SemanticLabel, "增量证书描述符") {
		return "🧬"
	}
	if strings.Contains(n.SemanticLabel, "Extension") || strings.Contains(n.SemanticLabel, "扩展") {
		return "🧩"
	}
	if strings.Contains(n.SemanticLabel, "PublicKey") || strings.Contains(n.SemanticLabel, "公钥") {
		return "🔑"
	}
	if strings.Contains(n.SemanticLabel, "signatureValue") || strings.Contains(n.SemanticLabel, "签名值") {
		return "✍️"
	}
	if n.Class == 2 {
		if n.Constructed {
			return "🏷️"
		}
		return "📌"
	}
	switch n.RawTag {
	case 6:
		return "🆔"
	case 16:
		return "📂"
	case 17:
		return "📦"
	case 2:
		return "🔢"
	case 3:
		return "🔑"
	case 4:
		if n.Encapsulated {
			return "📬"
		}
		return "🔤"
	case 5:
		return "⚪"
	case 12, 18, 19, 20, 22, 26, 27, 28, 30:
		return "📝"
	case 23, 24:
		return "🕒"
	case 1:
		return "🔘"
	default:
		if len(n.Children) > 0 {
			return "📁"
		}
		return "📄"
	}
}

// Asn1Structure 构造「🌳 ASN.1结构」主界面
func Asn1Structure(input *widget.Entry) *fyne.Container {
	statusLabel := widget.NewLabel("💡 输入 PEM / Base64 / Hex 数据或选择证书文件，支持一键展开、搜索与点击分栏查看")
	statusLabel.TextStyle = fyne.TextStyle{Italic: true}

	progressBar := widget.NewProgressBar()
	progressBar.Hide()

	explorerHolder := container.NewStack(
		container.NewCenter(widget.NewLabel("点击上方「🔍 解析ASN.1」或「📁 选择文件」开始解析")),
	)

	renderDecodedASN1 := func(decodedData []byte) {
		if len(decodedData) < 2 || len(decodedData) > 10*1024*1024 {
			fyne.Do(func() {
				dialog.ShowError(fmt.Errorf("解码后数据大小异常（%d 字节）", len(decodedData)), fyne.CurrentApp().Driver().AllWindows()[0])
				statusLabel.SetText("解析失败：数据大小异常")
				progressBar.Hide()
			})
			return
		}

		fyne.Do(func() {
			statusLabel.SetText("正在解析 ASN.1 语法树并注入证书语义标注...")
			progressBar.SetValue(0.6)
		})

		rootNode := helper.ParseAsn1(decodedData)
		explorer := NewASN1Explorer(rootNode, len(decodedData))
		totalNodes := countChildren(rootNode)

		fyne.Do(func() {
			explorerHolder.RemoveAll()
			explorerHolder.Add(explorer.Container)
			explorerHolder.Refresh()
			progressBar.Hide()
			if rootNode.Error != "" {
				statusLabel.SetText(fmt.Sprintf("⚠️ 解析完成（%d 字节，%d 个节点），含提示: %s", len(decodedData), totalNodes, rootNode.Error))
			} else {
				title := getRealTag(rootNode.Tag)
				if rootNode.SemanticLabel != "" {
					title = rootNode.SemanticLabel
				}
				statusLabel.SetText(fmt.Sprintf("✅ 解析完成：%s | 总长 %d 字节 | 共 %d 个节点（单击左侧任意节点即可在右侧查看详情与复制）",
					title, len(decodedData), totalNodes))
			}
		})
	}

	confirmButton := widget.NewButtonWithIcon("🔍 解析ASN.1", theme.ConfirmIcon(), func() {
		inputData := strings.TrimSpace(input.Text)
		if inputData == "" {
			dialog.ShowError(fmt.Errorf("请输入ASN.1数据"), fyne.CurrentApp().Driver().AllWindows()[0])
			return
		}

		go func() {
			util.GetHistoryDB().AddHistory("🌳 ASN.1结构", inputData)
			if historyManager := GetGlobalHistoryManager(); historyManager != nil {
				fyne.Do(func() {
					historyManager.LoadHistoryForTab("🌳 ASN.1结构")
				})
			}
		}()

		statusLabel.SetText("正在解码输入数据...")
		progressBar.Show()
		progressBar.SetValue(0.2)

		go func() {
			decodedData, err := decodeASN1InputFlexible(inputData)
			if err != nil {
				fyne.Do(func() {
					dialog.ShowError(fmt.Errorf("无法解码输入数据（支持 PEM / Base64 / Hex）:\n%v", err), fyne.CurrentApp().Driver().AllWindows()[0])
					statusLabel.SetText("解析失败：解码错误")
					progressBar.Hide()
				})
				return
			}
			renderDecodedASN1(decodedData)
		}()
	})

	selectFileBtn := buildButton("📁 选择文件", theme.FolderOpenIcon(), func() {
		win := fyne.CurrentApp().Driver().AllWindows()[0]
		fd := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil || reader == nil {
				if err != nil {
					dialog.ShowError(fmt.Errorf("打开文件失败: %v", err), win)
				}
				return
			}
			defer reader.Close()

			data := make([]byte, 0, 4096)
			buf := make([]byte, 4096)
			for {
				n, rErr := reader.Read(buf)
				if n > 0 {
					data = append(data, buf[:n]...)
				}
				if rErr != nil {
					break
				}
			}

			if util.IsASCIIOrChinese(data) {
				input.SetText(string(data))
			} else {
				input.SetText(util.Base64EncodeToString(data))
			}

			statusLabel.SetText("正在解析所选文件...")
			progressBar.Show()
			progressBar.SetValue(0.3)

			go func() {
				if len(data) > 2 && data[0] == 0x30 {
					renderDecodedASN1(data)
					return
				}
				decoded, decErr := decodeASN1InputFlexible(string(data))
				if decErr != nil {
					fyne.Do(func() {
						progressBar.Hide()
						dialog.ShowError(fmt.Errorf("解码文件失败: %v", decErr), win)
					})
					return
				}
				renderDecodedASN1(decoded)
			}()
		}, win)
		fd.SetFilter(storage.NewExtensionFileFilter([]string{".cer", ".crt", ".der", ".pem", ".p7b", ".p7c", ".crl", ".csr", ".p10", ".asn1", ".bin"}))
		fd.Show()
	})

	cancelButton := buildButton("🗑️ 清除", theme.CancelIcon(), func() {
		input.SetText("")
		explorerHolder.RemoveAll()
		explorerHolder.Add(container.NewCenter(widget.NewLabel("点击上方「🔍 解析ASN.1」或「📁 选择文件」开始解析")))
		explorerHolder.Refresh()
		statusLabel.SetText("💡 输入 PEM / Base64 / Hex 数据或选择证书文件，支持一键展开、搜索与点击分栏查看")
		progressBar.Hide()
	})

	buttonContainer := container.New(layout.NewGridLayout(3), confirmButton, selectFileBtn, cancelButton)
	topHeader := container.NewVBox(
		buttonContainer,
		statusLabel,
		progressBar,
		widget.NewSeparator(),
	)

	return container.NewBorder(topHeader, nil, nil, nil, explorerHolder)
}

func decodeASN1InputFlexible(inputData string) ([]byte, error) {
	trimmed := strings.TrimSpace(inputData)
	if strings.Contains(trimmed, "-----BEGIN ") {
		if block, _ := pem.Decode([]byte(trimmed)); block != nil {
			return block.Bytes, nil
		}
		return nil, fmt.Errorf("PEM 块格式损坏")
	}

	cleaned := cleanInputForASN1(trimmed)
	if cleaned == "" {
		return nil, fmt.Errorf("清理后的数据为空")
	}

	if len(cleaned)%2 == 0 && (strings.HasPrefix(cleaned, "30") || strings.HasPrefix(cleaned, "308")) {
		if h, hexErr := hex.DecodeString(cleaned); hexErr == nil && len(h) >= 2 && h[0] == 0x30 {
			return h, nil
		}
	}

	padded := cleaned
	if rem := len(padded) % 4; rem == 2 {
		padded += "=="
	} else if rem == 3 {
		padded += "="
	}
	if b, err := base64.StdEncoding.DecodeString(padded); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(padded); err == nil {
		return b, nil
	}
	if h, err := hex.DecodeString(cleaned); err == nil {
		return h, nil
	}
	return nil, fmt.Errorf("既不是有效的 PEM，也不是有效的 Base64 或 Hex 数据")
}

func getRealTag(tag int) string {
	prefix := ""
	orig := tag
	if 32 <= tag && tag < 64 {
		orig = tag - 32
	} else if 64 <= tag && tag < 96 {
		prefix = "Application "
		orig = tag - 64
	} else if 96 <= tag && tag < 128 {
		prefix = "Application "
		orig = tag - 96
	} else if 128 <= tag && tag < 160 {
		return fmt.Sprintf("[%d] IMPLICIT", tag-128)
	} else if 160 <= tag && tag < 192 {
		return fmt.Sprintf("[%d]", tag-160)
	} else if 192 <= tag && tag < 224 {
		prefix = "Private "
		orig = tag - 192
	} else if 224 <= tag && tag < 256 {
		prefix = "Private "
		orig = tag - 224
	}
	if name, ok := helper.TagToName[orig]; ok && name != "" {
		return prefix + name
	}
	return fmt.Sprintf("%sTag(%d)", prefix, orig)
}

func cleanInputForASN1(input string) string {
	cleaned := strings.ReplaceAll(input, " ", "")
	cleaned = strings.ReplaceAll(cleaned, "\n", "")
	cleaned = strings.ReplaceAll(cleaned, "\r", "")
	cleaned = strings.ReplaceAll(cleaned, "\t", "")
	return strings.TrimSpace(cleaned)
}

func countChildren(node helper.ASN1Node) int {
	count := 1
	for _, child := range node.Children {
		count += countChildren(*child)
	}
	return count
}

func getMaxDepth(node helper.ASN1Node) int {
	maxDepth := node.Depth
	for _, child := range node.Children {
		childDepth := getMaxDepth(*child)
		if childDepth > maxDepth {
			maxDepth = childDepth
		}
	}
	return maxDepth
}

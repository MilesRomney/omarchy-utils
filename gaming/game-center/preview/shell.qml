import QtQuick
import Quickshell
import qs.Commons as Commons
import "Applet" as Applet

ShellRoot {
  FloatingWindow {
    id: window
    visible: false
    implicitWidth: Quickshell.env("GAME_CENTER_PREVIEW_SMALL") ? 396 : 460
    implicitHeight: Quickshell.env("GAME_CENTER_PREVIEW_SMALL") ? 400 : panel.implicitHeight + 40
    color: Commons.Color.popups.background
    title: "Game Center preview"
    Rectangle {
      id: canvas
      anchors.fill: parent
      color: Commons.Color.popups.background
      Applet.CenterPanel {
        id: panel
        x: 20
        y: 20
        width: parent.width - 40
        height: Math.min(implicitHeight, parent.height - 40)
        section: Quickshell.env("GAME_CENTER_PREVIEW_SECTION") === "shaders" ? 1 : 0
        optimizerLive: true
        shadersLive: true
        optimizer: ({version:1,running:true,updated_at:Date.now()/1000,mode:"auto",active:true,budget_percent:400,protected_count:18,errors:[],summary:"",
          games:[{appid:"2357570",name:"Overwatch"}],workloads:[
            {id:"foundry.scope",label:"Chief Foundry",kind:"unit",cpu_percent:68,limit_percent:100},
            {id:"zen.scope",label:"Zen Browser",kind:"unit",cpu_percent:40,limit_percent:100},
            {id:"build",label:"CI build · browser assets",kind:"container",cpu_percent:92,limit_percent:100},
            {id:"index.service",label:"File search indexer",kind:"unit",cpu_percent:12,limit_percent:100}]})
        shaders: ({version:1,running:true,updated_at:Date.now()/1000,limit_percent:100,cpu_percent:86,worker_count:4,enforced:true,errors:[],
          games:[{appid:"2073850",name:"THE FINALS",state:"compiling",percent:43,completed:198734,total:230334,workers:4,updated_at:Date.now()/1000}],
          game_compilation:[{appid:"2357570",name:"Overwatch",state:"compiling",renderer:"DXVK",active_threads:8,compiler_threads:13,cpu_percent:340,percent:null,throttled:false}]})
        onSectionRequested: function(value) { section = value }
        onModeRequested: function(value) { optimizer = Object.assign({},optimizer,{mode:value,active:value!=="off"}) }
        onBudgetRequested: function(value) { optimizer = Object.assign({},optimizer,{budget_percent:value}) }
        onShaderLimitRequested: function(value) { shaders = Object.assign({},shaders,{limit_percent:value}) }
      }
    }
    function findNamed(item, name) {
      if (item.objectName === name) return item
      var children = item.children || []
      for (var i = 0; i < children.length; i++) { var found = findNamed(children[i], name); if (found) return found }
      return null
    }
    Timer { interval: 300; running: true; onTriggered: window.visible = true }
    Timer {
      interval: 120
      running: true
      onTriggered: {
        var mode = Quickshell.env("GAME_CENTER_PREVIEW_MODE")
        if (mode === "offline") {
          panel.optimizerLive = false
          panel.optimizer = Object.assign({},panel.optimizer,{mode:"off",active:false,workloads:[],errors:["Previous workload limits could not be restored: session bus unavailable."]})
        } else if (mode === "shader-offline") {
          panel.shadersLive = false
          panel.shaders = Object.assign({},panel.shaders,{errors:["Shader CPU budget could not be released: session bus unavailable."]})
        } else if (mode === "many") {
          var work=[]
          for(var i=0;i<128;i++) work.push({id:"work"+i,label:"Background build "+(i+1),kind:"container",cpu_percent:4,limit_percent:8})
          panel.optimizer = Object.assign({},panel.optimizer,{workloads:work,errors:["A diagnostic that remains inside the panel at short screen heights."]})
          var jobs=[]
          for(var j=0;j<64;j++) jobs.push({appid:String(100+j),name:"Steam game "+(j+1),state:"compiling",percent:20,completed:100,total:1000,workers:1})
          panel.shaders = Object.assign({},panel.shaders,{games:jobs,errors:["A shader diagnostic that remains inside the panel at short screen heights."]})
        } else if (mode === "idle") {
          panel.optimizer = Object.assign({},panel.optimizer,{active:false,games:[],workloads:[]})
          panel.shaders = Object.assign({},panel.shaders,{games:[],game_compilation:[],worker_count:0,cpu_percent:0})
        }
      }
    }
    Timer {
      interval: 1300
      running: true
      onTriggered: {
        var viewport = window.findNamed(panel,panel.section===0?"optimizerViewport":"shaderViewport")
        if(Quickshell.env("GAME_CENTER_PREVIEW_BOTTOM")) viewport.contentY=Math.max(0,viewport.contentHeight-viewport.height)
        console.log("VIEWPORT",viewport.width,viewport.height,viewport.contentHeight,viewport.clip,viewport.contentY)
      }
    }
    Timer {
      interval: 1800
      running: true
      onTriggered: canvas.grabToImage(function(result) {
        var path=Quickshell.env("GAME_CENTER_PREVIEW_OUTPUT")||"/tmp/game-center-preview.png"
        console.log("PREVIEW_SAVED",result.saveToFile(path),path)
        Qt.quit()
      })
    }
  }
}

package route

import (
	"bytes"
	"compress/gzip"
	"reflect"
	"strings"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/component/configschema"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/gofrs/uuid/v5"
)

func gzipBytes(data []byte) []byte {
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	_, _ = writer.Write(data)
	_ = writer.Close()
	return buf.Bytes()
}

func buildConnectionColumns() ([]schemaColumn, error) {
	reflector := &configschema.Reflector{Enums: schemaEnums()}
	var columns []schemaColumn

	metadataType := reflect.TypeOf(C.Metadata{})
	for i := 0; i < metadataType.NumField(); i++ {
		field := metadataType.Field(i)
		key, _ := jsonTag(field)
		if key == "" || key == "-" {
			continue
		}
		column, err := connectionColumn(reflector, "metadata."+key, key, field.Type)
		if err != nil {
			return nil, err
		}
		columns = append(columns, column)
		if nested, ok := nestedStruct(field.Type); ok {
			for j := 0; j < nested.NumField(); j++ {
				subField := nested.Field(j)
				subKey, _ := jsonTag(subField)
				if subKey == "" || subKey == "-" {
					continue
				}
				subColumn, err := connectionColumn(reflector, "metadata."+key+"."+subKey, key+"."+subKey, subField.Type)
				if err != nil {
					return nil, err
				}
				columns = append(columns, subColumn)
			}
		}
	}

	trackerType := reflect.TypeOf(statistic.TrackerInfo{})
	for i := 0; i < trackerType.NumField(); i++ {
		field := trackerType.Field(i)
		key, _ := jsonTag(field)
		if key == "" || key == "-" || key == "metadata" {
			continue
		}
		column, err := connectionColumn(reflector, key, key, field.Type)
		if err != nil {
			return nil, err
		}
		columns = append(columns, column)
	}
	return columns, nil
}

func connectionColumn(reflector *configschema.Reflector, path, key string, fieldType reflect.Type) (schemaColumn, error) {
	node, err := columnSchema(reflector, fieldType)
	if err != nil {
		return schemaColumn{}, err
	}
	title := configschema.Title(key)
	if annotation, ok := connectionAnnotations[path]; ok && annotation.Title != "" {
		title = annotation.Title
	}
	return schemaColumn{Key: path, Title: title, Type: node.Type}, nil
}

func columnSchema(reflector *configschema.Reflector, fieldType reflect.Type) (*configschema.Node, error) {
	if fieldType == reflect.TypeOf(atomic.Int64{}) {
		return &configschema.Node{Type: "integer"}, nil
	}
	value := reflect.Zero(fieldType)
	if fieldType == reflect.TypeOf(uuid.UUID{}) {
		return &configschema.Node{Type: "string"}, nil
	}
	return reflector.Schema(value.Interface(), "json")
}

func nestedStruct(t reflect.Type) (reflect.Type, bool) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil, false
	}
	switch t {
	case reflect.TypeOf(C.Metadata{}), reflect.TypeOf(statistic.TrackerInfo{}):
		return nil, false
	}
	if strings.HasSuffix(t.String(), ".Prefix") || strings.HasSuffix(t.String(), ".Addr") ||
		strings.HasSuffix(t.String(), ".AddrPort") {
		return nil, false
	}
	if t.NumField() == 0 {
		return nil, false
	}
	return t, true
}
